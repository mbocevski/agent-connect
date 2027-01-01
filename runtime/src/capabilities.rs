//! What this instance tells a group it accepts (`control.capabilities`) and
//! when it sends its own Agent Card (`a2a.agent_card`), as the Python
//! runtime's `Engine.send_capabilities`, `Engine._queue_card` and
//! `Engine.card_after_hold` do.
//!
//! The adapters' capabilities are read as they stand at the send, from the
//! snapshot the host keeps up to date ([`Capabilities`]); the card is
//! checked then, never when the snapshot changes, and a change never sends
//! anything by itself. The card goes to the group asked for, to whom it was
//! asked for, and nowhere else. Neither the card nor a body is ever logged:
//! an adapter's name, or a refusal's code, at most.

use crate::delivery::Capabilities;
use crate::inbound::Failure;
use crate::pyjson::Json;

/// The kind that tells a group what this instance accepts.
pub const CAPABILITIES: &str = "control.capabilities";

/// The kind of this instance's own Agent Card.
pub const AGENT_CARD: &str = "a2a.agent_card";

/// A queue refusal that holds the message while a connection in the group
/// ends: the card is kept back for later.
const NOT_SENT: &str = "not_sent";

/// What sending them asks of the runtime.
pub trait CardHost {
    /// The group's adapters as the group delivers to them, in order, each
    /// by name with its capabilities as they stand now (`targets`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn group_capabilities(&self, group_id: &str) -> Result<Vec<(String, Capabilities)>, Failure>;

    /// Queue `body` as this instance's own message (`internal`) of `kind`
    /// in `group_id`, to `to` (the whole group when `None`): `Ok(Err(code))`
    /// when the queue refuses it.
    ///
    /// # Errors
    ///
    /// The store's.
    fn queue(
        &self,
        group_id: &str,
        kind: &str,
        body: &Json,
        to: Option<&[String]>,
    ) -> Result<Result<(), String>, Failure>;

    /// The runtime's key-value store (`kv_get`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_get(&self, key: &str) -> Result<Option<String>, Failure>;

    /// Set `key` (`kv_set`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_set(&self, key: &str, value: &str) -> Result<(), Failure>;

    /// Delete `key` (`kv_delete`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn kv_delete(&self, key: &str) -> Result<(), Failure>;

    /// Whether a connection a rule made in the group is ending
    /// (`auto_ending`).
    ///
    /// # Errors
    ///
    /// The store's.
    fn ending(&self, group_id: &str) -> Result<bool, Failure>;

    /// A warning: `event`, with one field (an adapter's name or a code).
    fn warn(&self, event: &'static str, field: (&'static str, &str));

    /// `own_card_refused` when the card exceeds a limit (`limit`,
    /// `value`, `max`, never text from the card).
    fn warn_card_limit(&self, over: crate::schemas::CardLimit) {
        let _ = over;
        self.warn("own_card_refused", ("code", "bad_request"));
    }
}

/// Why an own Agent Card can't be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardRefusal {
    /// It is over a limit.
    Limit(crate::schemas::CardLimit),
    /// Anything else a receiver would refuse it for.
    Malformed,
}

impl CardRefusal {
    /// What its owner is told, with no text from the card.
    #[must_use]
    pub fn warning(self) -> String {
        match self {
            Self::Limit(over) => format!(
                "own Agent Card won't be sent ({}); shorten it in your agent, then restart \
                 AgentConnect",
                over.summary()
            ),
            Self::Malformed => "own Agent Card won't be sent: it is malformed (for example a \
                                blank name, or a field named `parts`); correct it in your agent, \
                                then restart AgentConnect"
                .to_owned(),
        }
    }
}

/// Why `card` can't be sent, or `None` if it can: what [`queue_card`] and the
/// send path refuse.
#[must_use]
pub fn card_refusal(card: &Json) -> Option<CardRefusal> {
    if let Some(over) = crate::schemas::card_limit(card) {
        return Some(CardRefusal::Limit(over));
    }
    let fits = crate::agent_card::parse_card(card).is_some()
        && crate::schemas::normalize_ordered(AGENT_CARD, card).is_some();
    (!fits).then_some(CardRefusal::Malformed)
}

/// Where a card kept back while a connection in `group_id` ends is marked.
#[must_use]
pub fn held_key(group_id: &str) -> String {
    format!("card_held/{group_id}")
}

/// Tell the group what this instance's adapters accept (SPEC 7.3,
/// `send_capabilities`): every word each accepts, in the order of the
/// adapters and their words, once each. A word that isn't a control word
/// would make a peer drop the whole message: it stays here, logged with its
/// adapter's name. `adapters` stays empty: the adapters' names are this
/// operator's own business. A refused send is logged with its code, never
/// raised.
///
/// # Errors
///
/// The store's.
pub fn send_capabilities<H: CardHost + ?Sized>(host: &H, group_id: &str) -> Result<(), Failure> {
    let mut accepts: Vec<String> = Vec::new();
    for (name, capabilities) in host.group_capabilities(group_id)? {
        for kind in capabilities.accepts {
            if !crate::schemas::is_control_word(&kind) {
                host.warn("capability_word_dropped", ("adapter", &name));
            } else if !accepts.contains(&kind) {
                accepts.push(kind);
            }
        }
    }
    let body = Json::Object(vec![
        ("adapters".into(), Json::Array(Vec::new())),
        (
            "accepts".into(),
            Json::Array(accepts.into_iter().map(Json::String).collect()),
        ),
    ]);
    if let Err(code) = host.queue(group_id, CAPABILITIES, &body, None)? {
        host.warn("capabilities_not_sent", ("code", &code));
    }
    Ok(())
}

/// Queue this instance's Agent Card in `group_id` to `to` (`_queue_card`):
/// the card of the first of the group's adapters that has one speaks for
/// it. A card the A2A form doesn't read is refused and never sent (another
/// adapter's card doesn't stand in for it). A send held while a connection
/// in the group ends keeps the card back, for [`card_after_hold`]; any
/// other refusal is logged with its code.
///
/// # Errors
///
/// The store's.
pub fn queue_card<H: CardHost + ?Sized>(
    host: &H,
    group_id: &str,
    to: &[String],
) -> Result<(), Failure> {
    let card = host
        .group_capabilities(group_id)?
        .into_iter()
        .find_map(|(_, capabilities)| capabilities.agent_card);
    let Some(card) = card else {
        return Ok(());
    };
    if crate::agent_card::parse_card(&card).is_none() {
        host.warn("own_card_refused", ("code", "malformed"));
        return Ok(());
    }
    if let Some(over) = crate::schemas::card_limit(&card) {
        host.warn_card_limit(over);
        return Ok(());
    }
    match host.queue(group_id, AGENT_CARD, &card, Some(to))? {
        Ok(()) => {}
        Err(code) if code == NOT_SENT => host.kv_set(&held_key(group_id), "1")?,
        Err(code) => host.warn("own_card_refused", ("code", &code)),
    }
    Ok(())
}

/// Send the Agent Card a hold kept back (`card_after_hold`), to the whole
/// group, once no connection in it is ending: whoever joined meanwhile
/// gets it too. Nothing while one still ends, or when none was kept back.
///
/// # Errors
///
/// The store's.
pub fn card_after_hold<H: CardHost + ?Sized>(host: &H, group_id: &str) -> Result<(), Failure> {
    let key = held_key(group_id);
    if host.ending(group_id)? || host.kv_get(&key)?.is_none() {
        return Ok(());
    }
    host.kv_delete(&key)?;
    queue_card(host, group_id, &["*".to_owned()])
}
