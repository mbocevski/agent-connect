//! What this instance tells a group it accepts and its own Agent Card, on
//! the node ([`crate::capabilities`]): read from the adapter registry's
//! snapshots, queued as this instance's own messages in the transaction
//! under way, so they commit with what asked for them.

use super::tx::InTx;
use super::{Node, lock};
use crate::capabilities::{self, CardHost};
use crate::delivery::Capabilities;
use crate::inbound::Failure;
use crate::platform::{Timer, Transport};
use crate::pyjson::Json;
use crate::send::Message;
use crate::store::{kv, trust};

/// Why the host's news of an adapter's capabilities was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CapabilitiesError {
    /// The adapters haven't started: the snapshot is read from each adapter
    /// as it is registered.
    #[error("the adapters haven't started")]
    NotStarted,
    /// No adapter is registered under that name.
    #[error("no adapter is registered as that")]
    Unknown,
}

impl<T: Transport + 'static, M: Timer + 'static> Node<T, M> {
    /// The host's news that the adapter registered as `name` now has
    /// `capabilities` (the A2A adapter's card loaded, say): its snapshot is
    /// replaced whole. Nothing is sent for it: the node reads the snapshot
    /// when it next tells a group (Python reads `capabilities()` then too),
    /// and the card is checked then. Logged by name and whether it has a
    /// card, never the card.
    ///
    /// # Errors
    ///
    /// [`CapabilitiesError`].
    pub fn set_capabilities(
        &self,
        name: &str,
        capabilities: Capabilities,
    ) -> Result<(), CapabilitiesError> {
        let running = self
            .adapters
            .running
            .get()
            .ok_or(CapabilitiesError::NotStarted)?;
        let entry = running
            .registry
            .get(name)
            .ok_or(CapabilitiesError::Unknown)?;
        let has_card = capabilities.agent_card.is_some();
        *lock(&entry.capabilities) = capabilities;
        tracing::info!(adapter = %name, has_card, "adapter_capabilities_set");
        Ok(())
    }
}

/// The senders' host over the transaction under way.
struct Cards<'t, 'a, T: Transport + 'static, M: Timer + 'static>(&'t InTx<'a, T, M>);

impl<T: Transport + 'static, M: Timer + 'static> CardHost for Cards<'_, '_, T, M> {
    fn group_capabilities(&self, group_id: &str) -> Result<Vec<(String, Capabilities)>, Failure> {
        // Before the adapters start there are none, as a runtime with no
        // adapters has none.
        let Some(running) = self.0.node.adapters.running.get() else {
            return Ok(Vec::new());
        };
        self.0
            .stored(|tx| running.registry.capabilities_of(tx, group_id))
    }

    fn queue(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
        to: Option<&[String]>,
    ) -> Result<Result<(), String>, Failure> {
        let message = Message {
            group_id: group_id.to_owned(),
            body: body.clone(),
            to: to.map(<[String]>::to_vec),
            kind: kind.to_owned(),
            origin: "agent".into(),
            reply_to: None,
            internal: true,
            addressee: None,
            floor_grant: false,
            daemon_control: false,
            instance: None,
        };
        Ok(match self.0.queue_message(&message)? {
            super::send::Queued::Done(..) => Ok(()),
            super::send::Queued::Refused(e) => Err(e.code),
        })
    }

    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure> {
        self.0.stored(|tx| kv::get(tx, key))
    }

    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure> {
        self.0.stored(|tx| kv::set(tx, key, value))
    }

    fn kv_delete(&self, key: &str) -> Result<(), Failure> {
        self.0.stored(|tx| kv::delete(tx, key))
    }

    fn ending(&self, group_id: &str) -> Result<bool, Failure> {
        self.0
            .stored(|tx| trust::ending(tx, group_id))
            .map(|ending| !ending.is_empty())
    }

    fn warn(&self, event: &'static str, (key, value): (&'static str, &str)) {
        match (event, key) {
            ("capability_word_dropped", _) => {
                tracing::warn!(adapter = %value, "capability_word_dropped");
            }
            ("capabilities_not_sent", _) => tracing::warn!(code = %value, "capabilities_not_sent"),
            ("own_card_refused", _) => log_own_card_refused(value, None),
            _ => tracing::warn!(event, "capabilities_warning"),
        }
    }

    fn warn_card_limit(&self, over: crate::schemas::CardLimit) {
        log_own_card_refused("bad_request", Some(over));
    }
}

fn log_own_card_refused(code: &str, over: Option<crate::schemas::CardLimit>) {
    let limit = over.map(|o| o.limit);
    let value = over.map(|o| o.value);
    let max = over.map(|o| o.max);
    tracing::warn!(code = %code, limit, value, max, "own_card_refused");
}

impl<T: Transport + 'static, M: Timer + 'static> InTx<'_, T, M> {
    /// Tell `group_id` what this instance's adapters accept
    /// ([`capabilities::send_capabilities`]), in this transaction.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn send_capabilities(&self, group_id: &str) -> Result<(), Failure> {
        capabilities::send_capabilities(&Cards(self), group_id)
    }

    /// Queue this instance's Agent Card in `group_id` to `to`
    /// ([`capabilities::queue_card`]), in this transaction.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn send_card(&self, group_id: &str, to: &[String]) -> Result<(), Failure> {
        capabilities::queue_card(&Cards(self), group_id, to)
    }

    /// Send the Agent Card a hold kept back in `group_id`, once no
    /// connection there is ending ([`capabilities::card_after_hold`]).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(super) fn card_after_hold(&self, group_id: &str) -> Result<(), Failure> {
        capabilities::card_after_hold(&Cards(self), group_id)
    }
}

#[cfg(test)]
mod tests;
