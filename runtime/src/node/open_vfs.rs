//! How a host without the native parts opens a node (the browser's): on
//! databases it opened itself ([`crate::vfs_data_dir`]), which are its to
//! lock, with the agent's token alone.

use std::sync::Arc;

use super::{Node, NodeError, Opened, Options};
use crate::config::Config;
use crate::identity::{load_identity, load_instance};
use crate::platform::{Clock, KeyStore, Timer, Transport};
use crate::tokens::{Presented, Tokens};
use crate::vfs_data_dir::VfsDataDir;

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Open the node on `databases`, its keys in `keys`. A caller that
    /// presents `agent` is the agent; nobody is the human, so every route
    /// reserved for the human refuses.
    ///
    /// # Errors
    ///
    /// [`NodeError`], [`NodeError::NativeOnly`] for a config that asks for
    /// what only a native host has.
    #[allow(clippy::too_many_arguments)] // `open`'s, and what the host opened
    pub fn open_on(
        config: &Config,
        keys: Arc<dyn KeyStore>,
        clock: Arc<dyn Clock>,
        timer: Arc<M>,
        transport: Arc<T>,
        options: Options,
        databases: VfsDataDir,
        agent: &Presented,
    ) -> Result<Self, NodeError> {
        // Refused, not ignored: each is a protection its user counts on.
        if config.isolation {
            return Err(NodeError::NativeOnly("isolation.enabled"));
        }
        if config.a2a_card_keys_file.is_some() {
            return Err(NodeError::NativeOnly("a2a.card_keys_file"));
        }
        let relay = (
            config.relay_ws().ok_or(NodeError::NoRelay)?,
            config.relay_http().ok_or(NodeError::NoRelay)?,
        );
        let identity = load_identity(keys.as_ref(), options.testing)?;
        let instance = load_instance(keys.as_ref(), &identity, options.testing, clock.as_ref())?;
        let VfsDataDir { mls, daemon } = databases;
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
                tokens: Tokens::agent_only(agent),
            },
        )
    }
}
