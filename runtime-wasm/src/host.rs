//! The browser host's gate (ADR-011 phase 4b): what it may do only once its
//! keys are durable. The browser keystore writes behind
//! ([`BrowserKeyStore::flush`]); a database key that never reached
//! IndexedDB would leave the database it protects unreadable, and a
//! connection could commit the member to state it can't keep. So the host
//! connects to the relay, and opens its storage ([`BrowserHost::data_dir`]),
//! only while the keystore has no unflushed writes.
//!
//! The gate keeps the runtime from getting ahead of its own keys. It is a
//! check inside the runtime, not a boundary: page code can call the
//! transport, or read the keystore's records, without it (SPEC §12).

use std::cell::Cell;
use std::sync::Arc;

use agentconnect_core::clock::Clock;
use agentconnect_core::{Instance, VfsFiles};
use agentconnect_runtime::backoff::Backoff;
use agentconnect_runtime::relay::{FrameSender, RelayError, RelayLink, RelayRest};

use crate::keystore::BrowserKeyStore;
use crate::storage::BrowserDataDir;
use crate::transport::{BrowserTimer, BrowserTransport};

/// Why the host refused.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The keystore has changes that aren't in IndexedDB yet: flush it.
    #[error("the keystore has unflushed writes: flush it first")]
    Unflushed,
    /// The relay client refused (a bad relay URL).
    #[error(transparent)]
    Relay(#[from] RelayError),
    /// This host opened its node already: it opens one, once.
    #[error("this host has opened its node already")]
    Opened,
    /// Not in a dedicated worker, the only place a member runs.
    #[error("a member opens only in a dedicated worker")]
    NotAWorker,
    /// A name that no member can have.
    #[error("a member's name has 1 to 64 characters: a to z, 0 to 9 and -")]
    Name,
    /// A setting that a browser member doesn't have.
    #[error("`{0}` isn't a setting of a browser member: remove it")]
    Setting(String),
    /// The settings are refused, as `config.toml`'s are.
    #[error("{0}")]
    Config(String),
    /// The browser gave no randomness.
    #[error("no randomness: {0}")]
    Randomness(String),
    /// The node refused.
    #[error(transparent)]
    Node(#[from] agentconnect_runtime::node::NodeError),
    /// Another worker or tab owns the member's storage, or holds its files
    /// while it goes away.
    #[error("{0}")]
    Held(String),
    /// The member that was asked for isn't stored, or its first start never
    /// finished.
    #[error("the member that was asked for isn't stored here")]
    Gone,
    /// Another member than the one that was asked for is stored.
    #[error("another member is stored here")]
    Another,
    /// The storage refused (see [`BrowserDataDir`]).
    #[error(transparent)]
    Storage(#[from] agentconnect_runtime::platform::StorageError),
}

/// A browser member's host: its keystore, and what depends on it.
#[derive(Debug)]
pub struct BrowserHost {
    keys: Arc<BrowserKeyStore>,
    opened: Cell<bool>,
}

impl BrowserHost {
    /// A host over `keys`.
    #[must_use]
    pub fn new(keys: Arc<BrowserKeyStore>) -> Self {
        Self {
            keys,
            opened: Cell::new(false),
        }
    }

    /// The keystore.
    #[must_use]
    pub fn keys(&self) -> &BrowserKeyStore {
        &self.keys
    }

    pub(crate) fn shared_keys(&self) -> Arc<BrowserKeyStore> {
        Arc::clone(&self.keys)
    }

    /// Refuse every call but the first, whatever became of that one.
    pub(crate) fn open_once(&self) -> Result<(), HostError> {
        if self.opened.replace(true) {
            return Err(HostError::Opened);
        }
        Ok(())
    }

    /// Whether everything the keystore holds is durable.
    ///
    /// # Errors
    ///
    /// [`HostError::Unflushed`] otherwise.
    pub fn ready(&self) -> Result<(), HostError> {
        if self.keys.has_unflushed_writes() {
            return Err(HostError::Unflushed);
        }
        Ok(())
    }

    /// The member's two databases (see [`crate::storage::open_member`]) in
    /// the SQLite VFS `vfs`, whose files are `files`, once the keys are
    /// durable: a database key that never reached IndexedDB would leave them
    /// unreadable. A new member's database key is made here, and kept before
    /// its files are made.
    ///
    /// # Errors
    ///
    /// [`HostError::Unflushed`], or the storage's refusal (lost state among
    /// them).
    pub async fn data_dir(
        &self,
        vfs: &str,
        files: &dyn VfsFiles,
    ) -> Result<BrowserDataDir, HostError> {
        self.ready()?;
        Ok(crate::storage::open_member(vfs, files, self.keys.as_ref()).await?)
    }

    /// The relay link (see [`RelayLink::new`]), once the keys are durable.
    ///
    /// # Errors
    ///
    /// [`HostError::Unflushed`], or the link's own refusal.
    #[allow(clippy::too_many_arguments)]
    pub fn relay_link(
        &self,
        url: impl Into<String>,
        host: impl Into<String>,
        instance: Arc<Instance>,
        clock: Arc<dyn Clock>,
        backoff: Backoff,
        frames: FrameSender,
    ) -> Result<RelayLink<BrowserTransport, BrowserTimer>, HostError> {
        self.ready()?;
        Ok(RelayLink::new(
            url,
            host,
            instance,
            clock,
            Arc::new(BrowserTimer),
            Arc::new(BrowserTransport),
            backoff,
            frames,
        )?)
    }

    /// Signed REST calls to the relay (see [`RelayRest::new`]), once the
    /// keys are durable.
    ///
    /// # Errors
    ///
    /// [`HostError::Unflushed`], or the client's own refusal.
    pub fn relay_rest(
        &self,
        base: &str,
        host: impl Into<String>,
        instance: Arc<Instance>,
        clock: Arc<dyn Clock>,
        last_ts: u64,
    ) -> Result<RelayRest<BrowserTransport, BrowserTimer>, HostError> {
        self.ready()?;
        Ok(RelayRest::new(
            base,
            host,
            instance,
            clock,
            Arc::new(BrowserTimer),
            Arc::new(BrowserTransport),
            last_ts,
            None,
        )?)
    }
}
