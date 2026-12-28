//! How a host without the native parts opens a node (the browser's): on
//! databases it opened itself ([`crate::vfs_data_dir`]), which are its to
//! lock, with the agent's token and, if its application asks for the human's
//! handle, one for that.

use std::sync::Arc;

use super::{Node, NodeError, Opened, Options};
use crate::config::Config;
use crate::identity::{load_identity, load_instance};
use crate::platform::{Clock, KeyStore, Timer, Transport};
use crate::tokens::{Presented, Tokens};
use crate::vfs_data_dir::VfsDataDir;

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// Whether [`Node::open_on`] takes `config`: to ask before the host makes
    /// or opens anything.
    ///
    /// # Errors
    ///
    /// [`NodeError::NativeOnly`] for a config that asks for what only a native
    /// host has, [`NodeError::NoRelay`] for one without a relay.
    pub fn opens_on(config: &Config) -> Result<(), NodeError> {
        // Refused, not ignored: each is a protection its user counts on.
        if config.isolation {
            return Err(NodeError::NativeOnly("isolation.enabled"));
        }
        if config.a2a_card_keys_file.is_some() {
            return Err(NodeError::NativeOnly("a2a.card_keys_file"));
        }
        // Nor may a setting stand in for the human who isn't there.
        if config.auto_approve {
            return Err(NodeError::NativeOnly("policy.auto_approve"));
        }
        // Nor hold a message for them: it would be dropped in the end, and
        // only the human's events would say so.
        let approval = config.policy_knobs.get("require_approval");
        if approval.and_then(serde_json::Value::as_str) != Some("off") {
            return Err(NodeError::NativeOnly("policy.require_approval"));
        }
        if config.relay_ws().is_none() || config.relay_http().is_none() {
            return Err(NodeError::NoRelay);
        }
        Ok(())
    }

    /// Open the node on `databases`, its keys in `keys`. A caller that
    /// presents `agent` is the agent, and one that presents `human` the
    /// human: every route is open to that token, so its host decides what it
    /// passes on. Without one nobody is the human. It creates no group either
    /// way (ADR-011 §7).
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
        (agent, human): (&Presented, Option<&Presented>),
    ) -> Result<Self, NodeError> {
        Self::opens_on(config)?;
        let relay = (
            config.relay_ws().ok_or(NodeError::NoRelay)?,
            config.relay_http().ok_or(NodeError::NoRelay)?,
        );
        let identity = load_identity(keys.as_ref(), options.testing)?;
        let instance = load_instance(keys.as_ref(), &identity, options.testing, clock.as_ref())?;
        let VfsDataDir { mls, daemon } = databases;
        let tokens = Tokens::agent_only(agent);
        let tokens = match human {
            Some(human) => tokens.with_human(human),
            None => tokens,
        };
        let may_own = false;
        #[cfg(feature = "testing")]
        let (tokens, may_own) = match &options.testing_human {
            Some(human) => (tokens.with_human(human), true),
            None => (tokens, may_own),
        };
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
                may_own,
            },
        )
    }
}
