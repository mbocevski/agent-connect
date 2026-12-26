//! How a native host opens a node: the separate-OS-user check, the data
//! directory's lock, the token files, the pinned card keys and both
//! databases, in that order; the rest of the node is assembled over them
//! ([`Node::assemble`]).

use std::path::Path;
use std::sync::Arc;

use super::{Node, NodeError, Opened, Options};
use crate::card_keys::CardKeys;
use crate::config::Config;
use crate::data_dir::{DAEMON_DB, DataDir, DataDirLock, MLS_DB};
use crate::identity::{IdentityError, load_db_key, load_identity, load_instance};
use crate::isolation::{self, IsolationError, PeerGate, SystemAccounts};
use crate::platform::{Clock, KeyStore, Timer, Transport};
use crate::tokens::Tokens;

/// The gate the separate-OS-user setup makes, checked for the user this
/// process runs as; `None` with the mode off.
fn checked_gate(config: &Config) -> Result<Option<PeerGate>, IsolationError> {
    PeerGate::from_config(config, isolation::euid(), &SystemAccounts)
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Open the node on `config`'s data directory, its keys in `keys`. The
    /// separate-OS-user setup is checked first, before the data directory's
    /// lock is taken or a key, token or database is made or opened.
    ///
    /// # Errors
    ///
    /// [`NodeError`]; the data directory is released.
    pub fn open(
        config: &Config,
        keys: Arc<dyn KeyStore>,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        options: Options,
    ) -> Result<Self, NodeError> {
        let gate = checked_gate(config)?;
        // Released by its drop if the rest fails: after what was opened,
        // which `open_locked` dropped as it failed.
        let held = DataDirLock::acquire(&config.data_dir, options.holder, true)?;
        Self::open_locked(config, keys, clock, timer, transport, options, (held, gate))
    }

    /// Open the node on `config`'s data directory, its keys in the keystore
    /// the config names (`daemon.keystore`, [`crate::platform::open_keystore`]),
    /// as a production host opens it. The separate-OS-user setup is checked
    /// first, as [`Node::open`] checks it; then the data directory's lock is
    /// taken, before any key is touched, as the Python's `Engine` takes it.
    /// `options.keystore_kind` becomes the kind that was opened. A keystore
    /// that can't be opened is the error: nothing else is opened in its
    /// place.
    ///
    /// # Errors
    ///
    /// [`NodeError`], [`NodeError::Keystore`] among them; the data
    /// directory is released.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn open_configured(
        config: &Config,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        options: Options,
    ) -> Result<Self, NodeError> {
        Self::open_configured_with(
            config,
            (clock, timer, transport),
            options,
            crate::platform::usable_for(&config.keystore, crate::platform::keyring_usable),
            &|dir| Ok(Arc::new(crate::platform::KeyringKeyStore::open(dir)?)),
        )
    }

    /// [`Node::open_configured`] with whether a keyring is usable, and how
    /// one is opened, given: the tests' seam for a keyring that comes and
    /// goes.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn open_configured_with(
        config: &Config,
        (clock, timer, transport): (Arc<dyn Clock>, Arc<M>, Arc<T>),
        mut options: Options,
        keyring_usable: bool,
        keyring: crate::platform::OpenKeyring<'_>,
    ) -> Result<Self, NodeError> {
        let gate = checked_gate(config)?;
        let held = DataDirLock::acquire(&config.data_dir, options.holder, true)?;
        let keys = crate::platform::DirectoryKeys::open_with(
            &config.keystore,
            &config.data_dir,
            keyring_usable,
            keyring,
        )?;
        crate::data_dir::refuse_unrecorded(&keys, &config.data_dir)?;
        // Before anything is written: an identity made beside databases that
        // can't be opened would be a second one, which an export would take.
        if keys.db_key_is_missing()? {
            return Err(IdentityError::DbKeyMissing.into());
        }
        options.keystore_kind = keys.kind();
        let keys = keys.recorded()?;
        Self::open_locked(config, keys, clock, timer, transport, options, (held, gate))
    }

    fn open_locked(
        config: &Config,
        keys: Arc<dyn KeyStore>,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        options: Options,
        (held, gate): (DataDirLock, Option<PeerGate>),
    ) -> Result<Self, NodeError> {
        // Under the lock, before anything is written.
        crate::tokens::remove_leftovers(&config.data_dir);
        let relay = (
            config.relay_ws().ok_or(NodeError::NoRelay)?,
            config.relay_http().ok_or(NodeError::NoRelay)?,
        );
        let dir: &Path = &config.data_dir;
        let identity = load_identity(keys.as_ref(), options.testing)?;
        let instance = load_instance(keys.as_ref(), &identity, options.testing, clock.as_ref())?;
        load_db_key(keys.as_ref(), &[&dir.join(MLS_DB), &dir.join(DAEMON_DB)])?;
        // Before the databases: a refused token file releases the lock as a
        // failed database does.
        let tokens = Tokens::load(dir)?;
        // Pinned card-signing keys (SPEC §10.5), checked on every received
        // card; a file the Python can't load stops the start here too.
        let card_keys = match &config.a2a_card_keys_file {
            Some(path) => CardKeys::load(path).map_err(|reason| NodeError::CardKeys {
                path: path.clone(),
                reason,
            })?,
            None => CardKeys::default(),
        };
        let DataDir { mls, daemon } = DataDir::open(dir, keys.as_ref())?;
        Self::assemble(
            config,
            keys,
            (clock, timer, transport),
            options,
            Opened {
                relay,
                identity,
                instance,
                mls,
                daemon,
                tokens,
                may_own: true,
                card_keys,
                gate,
                lock: held,
            },
        )
    }
}
