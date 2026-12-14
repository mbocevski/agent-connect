//! Who may connect to the local API's sockets (`isolation.PeerGate`): the
//! seam the separate-OS-user mode fills.
//!
//! The server reads a connection's peer credentials and asks the gate
//! before it reads a byte; a refusal is answered 403 `peer_refused` at
//! once. The gate also says whether there is a restricted tier's socket,
//! and opens each socket to its group once the server has bound it 0600.
//! [`OpenGate`] is the gate with the mode off.

use std::io;
use std::path::{Path, PathBuf};

/// A connection's peer, as its socket reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    /// Its user.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// Its process, where the platform reports one.
    pub pid: Option<i32>,
}

/// What the gate let in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// The peer's user, with the mode on (`PeerGate.peer_uid`); `None`
    /// with it off, when every peer is the runtime's own user.
    pub uid: Option<u32>,
    /// The human's token is taken from this peer (`human_allowed`).
    pub human_allowed: bool,
    /// The restricted tier's token is taken from this peer
    /// (`restricted_allowed`).
    pub restricted_allowed: bool,
}

/// The separate-OS-user gate.
pub trait Gate: Send + Sync + 'static {
    /// Whether to serve a connection from `peer` (`None`: its credentials
    /// couldn't be read), which came on the restricted tier's socket if
    /// `restricted` (`PeerGate.admit`). `None` refuses it unread.
    fn admit(&self, peer: Option<PeerCred>, restricted: bool) -> Option<Admitted>;

    /// Where the restricted tier's socket is bound, if there is a tier
    /// (`serves_restricted`).
    fn restricted_socket(&self) -> Option<PathBuf>;

    /// Open the main socket, bound 0600, to those it serves
    /// (`PeerGate.publish`).
    ///
    /// # Errors
    ///
    /// The file system's.
    fn publish(&self, socket: &Path) -> io::Result<()>;

    /// Open the restricted tier's socket, bound 0600, to its group
    /// (`publish_restricted`).
    ///
    /// # Errors
    ///
    /// The file system's.
    fn publish_restricted(&self, socket: &Path) -> io::Result<()>;
}

/// The gate with the separate-OS-user mode off (`PeerGate()`): every peer
/// is the runtime's own user, as the 0600 socket ensures, and there is no
/// restricted tier.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenGate;

impl Gate for OpenGate {
    fn admit(&self, _: Option<PeerCred>, restricted: bool) -> Option<Admitted> {
        (!restricted).then_some(Admitted {
            uid: None,
            human_allowed: true,
            restricted_allowed: false,
        })
    }

    fn restricted_socket(&self) -> Option<PathBuf> {
        None
    }

    fn publish(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    fn publish_restricted(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_the_mode_off_the_main_socket_admits_all_and_there_is_no_tier() {
        let gate = OpenGate;
        let peer = PeerCred {
            uid: 1,
            gid: 1,
            pid: None,
        };
        assert_eq!(
            gate.admit(Some(peer), false),
            Some(Admitted {
                uid: None,
                human_allowed: true,
                restricted_allowed: false,
            })
        );
        assert_eq!(gate.admit(None, false).map(|a| a.uid), Some(None));
        assert_eq!(gate.admit(Some(peer), true), None);
        assert_eq!(gate.restricted_socket(), None);
        gate.publish(Path::new("/x")).unwrap();
        gate.publish_restricted(Path::new("/x")).unwrap();
    }
}
