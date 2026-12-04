//! Requests to a host that untrusted text names (SPEC §13.2.4): an owner
//! domain from a listing, or a directory's host. The runtime resolves the
//! name once, keeps only the public addresses
//! ([`crate::ownerfile::public_addresses`]) and has the request sent to one
//! of them and nowhere else, so the name can't be made to point at this
//! machine's own network between the check and the connection (DNS
//! rebinding). The host provides the two steps.
//!
//! It is a seam of its own, apart from [`super::Transport`], because not
//! every host can provide it: a browser can neither resolve a name nor
//! choose the address a request goes to. A runtime built for a host without
//! it doesn't have the features that need it (owner-file checks, the
//! directory client). How a browser member gets them is open (ADR-011,
//! phase 4).

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::transport::{HttpRequest, HttpResponse, TransportError};

/// Name resolution and requests pinned to an address, as the host
/// provides them.
pub trait PinnedTransport: Send + Sync {
    /// Every address `host` resolves to, looked up once. The runtime passes
    /// an absolute name (`example.org.`), so no search domain applies.
    ///
    /// # Errors
    ///
    /// [`TransportError::Request`] when the name doesn't resolve.
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = Result<Vec<IpAddr>, TransportError>> + Send;

    /// Send `request` over a new connection to `address` and nowhere else:
    /// the URL's host is never looked up (an IP literal in the URL that
    /// isn't `address` is refused). The port is the URL's; TLS checks the
    /// certificate and sends SNI for the URL's host, and the `Host` header
    /// names it. HTTP/1.1, no proxy, no redirect followed, no connection
    /// kept or reused. At most `max_body + 1` bytes of the body are read:
    /// a longer body comes back cut there, so it is still longer than the
    /// cap, never read whole.
    ///
    /// `timeout` bounds the whole exchange: connecting, the answer's head
    /// and its body. A server that stays silent or sends a byte at a time
    /// holds the call no longer than that.
    ///
    /// # Errors
    ///
    /// [`TransportError::TimedOut`] past `timeout`, else
    /// [`TransportError::Request`].
    fn request_to(
        &self,
        request: HttpRequest,
        address: IpAddr,
        max_body: usize,
        timeout: Duration,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}

type Responder = dyn Fn(&HttpRequest, IpAddr) -> Result<HttpResponse, TransportError> + Send + Sync;

/// One request a [`MemoryPinnedTransport`] answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedRequest {
    /// The request.
    pub request: HttpRequest,
    /// The address it was sent to.
    pub address: IpAddr,
    /// The cap it was read with.
    pub max_body: usize,
    /// The time it was given.
    pub timeout: Duration,
}

/// [`PinnedTransport`] in memory, for tests: names resolve to what the test
/// set (any other name doesn't resolve), and requests are answered by the
/// test's responder, their bodies cut as the native one cuts them. Every
/// lookup and request is recorded.
pub struct MemoryPinnedTransport {
    names: HashMap<String, Vec<IpAddr>>,
    responder: Arc<Responder>,
    lookups: Mutex<Vec<(String, u16)>>,
    requests: Mutex<Vec<PinnedRequest>>,
}

impl std::fmt::Debug for MemoryPinnedTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryPinnedTransport")
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl MemoryPinnedTransport {
    /// A transport whose names resolve as `names` says and whose requests
    /// `responder` answers.
    pub fn new(
        names: HashMap<String, Vec<IpAddr>>,
        responder: impl Fn(&HttpRequest, IpAddr) -> Result<HttpResponse, TransportError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            names,
            responder: Arc::new(responder),
            lookups: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Every lookup so far, in order: the name and the port.
    #[must_use]
    pub fn lookups(&self) -> Vec<(String, u16)> {
        locked(&self.lookups).clone()
    }

    /// Every request so far, in order.
    #[must_use]
    pub fn requests(&self) -> Vec<PinnedRequest> {
        locked(&self.requests).clone()
    }
}

impl PinnedTransport for MemoryPinnedTransport {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = Result<Vec<IpAddr>, TransportError>> + Send {
        locked(&self.lookups).push((host.to_owned(), port));
        let answer = self
            .names
            .get(host)
            .cloned()
            .ok_or_else(|| TransportError::Request("no such name".into()));
        async move { answer }
    }

    fn request_to(
        &self,
        request: HttpRequest,
        address: IpAddr,
        max_body: usize,
        timeout: Duration,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        let answer = (self.responder)(&request, address).map(|mut r| {
            r.body.truncate(max_body.saturating_add(1));
            r
        });
        locked(&self.requests).push(PinnedRequest {
            request,
            address,
            max_body,
            timeout,
        });
        async move { answer }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn names_resolve_as_set_and_bodies_are_cut_past_the_cap() {
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        let net = MemoryPinnedTransport::new(
            HashMap::from([("example.org.".to_owned(), vec![address])]),
            |_, _| {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: b"0123456789".to_vec(),
                })
            },
        );
        assert_eq!(
            net.resolve("example.org.", 443).await.unwrap(),
            vec![address]
        );
        assert!(net.resolve("other.example.", 443).await.is_err());
        assert_eq!(
            net.lookups(),
            vec![
                ("example.org.".to_owned(), 443),
                ("other.example.".to_owned(), 443)
            ]
        );
        let request = HttpRequest {
            method: "GET".into(),
            url: "https://example.org/".into(),
            headers: vec![],
            body: vec![],
        };
        let second = Duration::from_secs(1);
        let got = net
            .request_to(request.clone(), address, 3, second)
            .await
            .unwrap();
        assert_eq!(got.body, b"0123");
        let whole = net
            .request_to(request.clone(), address, 10, second)
            .await
            .unwrap();
        assert_eq!(whole.body, b"0123456789");
        assert_eq!(
            net.requests()[0],
            PinnedRequest {
                request,
                address,
                max_body: 3,
                timeout: second,
            }
        );
        assert!(format!("{net:?}").starts_with("MemoryPinnedTransport"));
    }
}
