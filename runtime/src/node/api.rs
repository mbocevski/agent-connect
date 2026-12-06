//! The node's face to the local API (ADR-011 §3): a typed method per route,
//! which a host's HTTP server calls (today the Python `ApiServer`, through
//! the bindings). The server keeps the transport, the route table, the
//! request shapes, the per-scope caps and the separate-OS-user check; the
//! node admits the caller from the token the request presented, runs the
//! route in its own transaction with itself as every service's host, and
//! answers JSON or an [`ApiError`].
//!
//! Admission happens inside each call, from the raw token
//! ([`Presented`], zeroized when dropped and never shown): a [`Human`] can't
//! cross into the host, so a proof never outlives the request that gave it.

pub mod trust;

use crate::errors::ApiError;
use crate::platform::{Storage as _, StorageError, Timer, Transport, Tx};
use crate::tokens::{Human, Presented};

use super::Node;

/// Who a route lets in: its `RouteSpec`'s `human` and `restricted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    /// The human token only.
    pub human: bool,
    /// The restricted tier's agent may call it too, for its groups (ADR-007
    /// Decision 6).
    pub restricted: bool,
}

/// What the server knows of the request's connection: the socket it came
/// on, and the separate-OS-user gate's verdicts on its peer
/// (`PeerGate.human_allowed`, `restricted_allowed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// It came on the restricted tier's socket.
    pub restricted_socket: bool,
    /// The human token is accepted from this peer.
    pub human_allowed: bool,
    /// The restricted token is accepted from this peer.
    pub restricted_allowed: bool,
}

/// Who the presented token proved, for a route that let it in.
#[derive(Debug)]
pub enum Caller<'req> {
    /// The human, with its proof for the human-only services.
    Human(Human<'req>),
    /// The agent.
    Agent,
    /// The restricted tier's agent.
    Restricted,
}

fn refuse(status: u16, code: &str, message: &str) -> ApiError {
    ApiError::new(status, code, message)
}

/// An unexpected failure, as the Python's catch-all answers it: the reason
/// stays in the daemon.
pub(crate) fn internal(e: &StorageError) -> ApiError {
    tracing::warn!(reason = %e, "api_internal");
    refuse(500, "internal", "internal error")
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Check the request's token against the route (`ApiServer._authorize`
    /// and the restricted-tier check of `_route`). `token` is the bearer
    /// token, or `None` when the request had no bearer authorization. The
    /// comparison is against the tokens' SHA-256s, in constant time, and no
    /// refusal carries the token.
    ///
    /// # Errors
    ///
    /// `401 auth_failed` for no token or one that is none of the three;
    /// `403 peer_refused` for the restricted token off its socket, or a
    /// token the peer may not use; `403 human_only` for another token on a
    /// human route; `404 not_found` for the restricted token on a route its
    /// tier doesn't reach.
    pub fn admit<'req>(
        &self,
        token: Option<&'req Presented>,
        access: Access,
        peer: Peer,
    ) -> Result<Caller<'req>, ApiError> {
        let Some(token) = token.filter(|t| !t.as_str().is_empty()) else {
            return Err(refuse(401, "auth_failed", "missing bearer token"));
        };
        let human = self.tokens.human.admit(token.as_str());
        let agent = self.tokens.agent.matches(token.as_str());
        let restricted = self.tokens.restricted.matches(token.as_str());
        if human.is_none() && !agent && !restricted {
            return Err(refuse(401, "auth_failed", "invalid token"));
        }
        if peer.restricted_socket != restricted || (restricted && !peer.restricted_allowed) {
            return Err(refuse(
                403,
                "peer_refused",
                "this token isn't accepted here",
            ));
        }
        if restricted {
            // The tier's agent reaches its groups and nothing else.
            if !access.restricted {
                return Err(if access.human {
                    refuse(403, "human_only", "this operation needs the human token")
                } else {
                    refuse(404, "not_found", "no such endpoint")
                });
            }
            return Ok(Caller::Restricted);
        }
        if human.is_some() && !peer.human_allowed {
            return Err(refuse(
                403,
                "peer_refused",
                "the human token is not accepted from this user",
            ));
        }
        match human {
            Some(proof) => Ok(Caller::Human(proof)),
            None if access.human => Err(refuse(
                403,
                "human_only",
                "this operation needs the human token",
            )),
            None => Ok(Caller::Agent),
        }
    }

    /// Run `f` on the daemon store, in one transaction: a route's read.
    pub(crate) fn read<R>(
        &self,
        f: impl FnOnce(&mut dyn Tx) -> Result<R, StorageError>,
    ) -> Result<R, ApiError> {
        let databases = self
            .databases()
            .ok_or_else(|| internal(&StorageError::Backend("the node is stopped".into())))?;
        databases.store().transaction(f).map_err(|e| internal(&e))
    }
}
