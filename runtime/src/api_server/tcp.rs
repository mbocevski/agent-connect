//! The local API on loopback TCP (`ApiServer.start` with `api_tcp_port`):
//! `127.0.0.1` only, TLS 1.2 or later with the certificate [`super::tls`]
//! keeps, which the clients pin.
//!
//! The handshake runs once the connection is counted, within the head's
//! deadline, so connections that never finish it are held to the same
//! limits as ones that never finish their headers. One that gives way
//! during its handshake is closed without a byte: a plaintext answer there
//! would read to the client as a server that doesn't speak TLS, the sign of
//! another process on the port. Past the handshake it is a request as on
//! the socket, refused if it carries an `Origin` or a `Host` that doesn't
//! name this listener (`check_origin`).
//!
//! The certificate is renewed while the server runs, at its renewal time:
//! new handshakes use the new one. A renewal that fails keeps the old one
//! and is tried again after [`RENEW_RETRY`].

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use super::gate::Gate;
use super::head::Head;
use super::server::{Shared, admit, answer_on, unpend};
use super::tls::{self, ServerCert};
use super::{Answer, Conn, HEADER_TIMEOUT_MS, Routes, Server};
use crate::platform::Timer;

/// The address the listener binds, and the one a `Host` may name besides
/// `localhost`.
pub const HOST: &str = "127.0.0.1";

/// How long after a failed renewal it is tried again (`RENEW_RETRY_SECS`).
pub const RENEW_RETRY: Duration = Duration::from_hours(1);

/// A request on loopback TCP must carry no `Origin` (a browser's), and a
/// `Host` naming this listener (no DNS rebinding): defence in depth, the
/// bearer token already stops both (`_check_origin`). Nothing to check on
/// the socket (`port` is `None`).
///
/// # Errors
///
/// `403 forbidden`, as the Python server refuses either.
pub(super) fn check_origin(port: Option<u16>, head: &Head) -> Result<(), Answer> {
    let Some(port) = port else {
        return Ok(());
    };
    let header = |name: &str| {
        head.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    if header("origin").is_some() {
        return Err(Answer::error(
            403,
            "forbidden",
            "browser requests are not accepted",
        ));
    }
    let named = header("host");
    if named != Some(&format!("{HOST}:{port}")) && named != Some(&format!("localhost:{port}")) {
        return Err(Answer::error(403, "forbidden", "unexpected Host header"));
    }
    Ok(())
}

/// The certificate every new handshake is served, swapped by a renewal.
#[derive(Debug)]
struct Current(RwLock<Arc<CertifiedKey>>);

impl ResolvesServerCert for Current {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self
                .0
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ))
    }
}

fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// `cert` as rustls serves it: the key read from the zeroized PKCS#8 in
/// place, never copied, and checked to be the certificate's.
fn certified(cert: &ServerCert) -> std::io::Result<Arc<CertifiedKey>> {
    let unservable =
        |e: rustls::Error| std::io::Error::other(format!("the certificate can't be served: {e}"));
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der()));
    let signing = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&key).map_err(unservable)?;
    let certified = CertifiedKey::new(vec![CertificateDer::from(cert.cert_der.clone())], signing);
    certified.keys_match().map_err(unservable)?;
    Ok(Arc::new(certified))
}

fn cert_error(e: tls::CertError) -> std::io::Error {
    match e {
        tls::CertError::NotPrivate(_) => {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        }
        tls::CertError::Io(e) => e,
        tls::CertError::Make => std::io::Error::other(e.to_string()),
    }
}

impl Server {
    /// Listen on `127.0.0.1:port` over TLS with the certificate kept in
    /// `data_dir` ([`tls::ensure`], made or replaced first as it needs),
    /// and renew it while running (`ApiServer.start` with
    /// `api_tcp_port`). The certificate's dates and every deadline are
    /// taken from `timer`'s own time. Port 0 takes any free one.
    ///
    /// # Errors
    ///
    /// The certificate's (a file that isn't private is
    /// `PermissionDenied`), or the bind's.
    pub fn start_tcp<R: Routes, M: Timer + 'static>(
        port: u16,
        data_dir: &Path,
        routes: R,
        gate: Arc<dyn Gate>,
        timer: Arc<M>,
    ) -> std::io::Result<Self> {
        let (cert, _) = tls::ensure(data_dir, timer.now()).map_err(cert_error)?;
        let current = Arc::new(Current(RwLock::new(certified(&cert)?)));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .map_err(std::io::Error::other)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(&current) as Arc<dyn ResolvesServerCert>);
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = std::net::TcpListener::bind((HOST, port))?;
        listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(listener)?;
        let port = listener.local_addr()?.port();
        let (stop, stopped) = watch::channel(false);
        let (active, idle) = watch::channel(0usize);
        let shared = Arc::new(Shared {
            routes,
            gate,
            timer,
            paths: [None, None],
            port: Some(port),
            pending: Mutex::new(Vec::new()),
            next: AtomicU64::new(0),
            stop: stopped,
            active,
        });
        tracing::info!(transport = "tcp", "api_listening");
        // The renewal is counted as a connection is, so `stop` waits for
        // it: a guard gives its count back however it ends.
        shared.active.send_modify(|n| *n += 1);
        let renewal = Renewal {
            shared: Arc::clone(&shared),
            current,
            data_dir: data_dir.to_owned(),
        };
        let accepts = vec![
            tokio::spawn(accept(listener, Arc::clone(&shared), acceptor)),
            tokio::spawn(renewal.run(cert.renew_at())),
        ];
        Ok(Self {
            path: PathBuf::new(),
            tcp: Some(format!("https://{HOST}:{port}")),
            restricted: None,
            stop,
            active: idle,
            accepts,
        })
    }
}

/// Gives a counted task's count back when it ends, however it ends.
struct Counted<'a>(&'a watch::Sender<usize>);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

async fn accept<R: Routes, M: Timer + 'static>(
    listener: TcpListener,
    shared: Arc<Shared<R, M>>,
    acceptor: TlsAcceptor,
) {
    let mut stop = shared.stop.clone();
    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                shared.active.send_modify(|n| *n += 1);
                let shared = Arc::clone(&shared);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _counted = Counted(&shared.active);
                    serve(&shared, stream, &acceptor).await;
                });
            }
        }
    }
}

/// One connection on loopback TCP: counted, its handshake within the
/// head's deadline, then its request as on the socket (`_serve_one`,
/// `_handshake`). A TCP peer's user can't be known: the gate is asked with
/// none, and only the totals limit it.
async fn serve<R: Routes, M: Timer>(
    shared: &Shared<R, M>,
    stream: TcpStream,
    acceptor: &TlsAcceptor,
) {
    let Some(admitted) = shared.gate.admit(None, false) else {
        // Not before a handshake, in plaintext: closed with nothing.
        return;
    };
    let conn = Conn {
        restricted: false,
        peer: None,
        human_allowed: admitted.human_allowed,
        restricted_allowed: admitted.restricted_allowed,
    };
    let id = shared.next.fetch_add(1, Ordering::Relaxed);
    let started = shared.timer.now();
    let mut evicted = admit(shared, id, None, started);
    let head_by = started + Duration::from_millis(HEADER_TIMEOUT_MS);
    let mut stop = shared.stop.clone();
    let handshake = tokio::select! {
        done = acceptor.accept(stream) => done.ok(),
        // Gave way, the server stopping, or the deadline: closed without a
        // byte, the stream dropped with the handshake.
        _ = &mut evicted => None,
        _ = stop.wait_for(|s| *s) => None,
        () = shared.timer.sleep_until(head_by) => None,
    };
    let Some(tls) = handshake else {
        unpend(shared, id);
        return;
    };
    // The request's own deadlines start now, as the Python server reads its
    // head after the handshake.
    answer_on(shared, tls, conn, id, shared.timer.now(), evicted).await;
}

/// The certificate's renewal while the server runs (`_renew`).
struct Renewal<R: Routes, M: Timer> {
    shared: Arc<Shared<R, M>>,
    current: Arc<Current>,
    data_dir: PathBuf,
}

impl<R: Routes, M: Timer> Renewal<R, M> {
    /// At `due`, replace the certificate as [`tls::ensure`] says and serve
    /// the new one to every new handshake; one that fails keeps the old
    /// and is tried again after [`RENEW_RETRY`]. Until the server stops.
    async fn run(self, mut due: SystemTime) {
        let _counted = Counted(&self.shared.active);
        let mut stop = self.shared.stop.clone();
        loop {
            tokio::select! {
                _ = stop.wait_for(|s| *s) => return,
                () = self.shared.timer.sleep_until(due) => {}
            }
            let renewed = tls::ensure(&self.data_dir, self.shared.timer.now())
                .map_err(|e| match e {
                    tls::CertError::NotPrivate(_) => "not_private",
                    tls::CertError::Io(_) => "io",
                    tls::CertError::Make => "make",
                })
                .and_then(|(cert, _)| {
                    certified(&cert)
                        .map(|key| (cert, key))
                        .map_err(|_| "unservable")
                });
            match renewed {
                Ok((cert, key)) => {
                    *self
                        .current
                        .0
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
                    due = cert.renew_at();
                }
                Err(error) => {
                    tracing::warn!(error, "api_tls_renewal_failed");
                    due = self.shared.timer.now() + RENEW_RETRY;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
