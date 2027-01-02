//! What this instance tells a group it accepts (`control.capabilities`) and
//! when it sends its own Agent Card (`a2a.agent_card`), as the Python
//! runtime's `Engine.send_capabilities`, `Engine._queue_card` and
//! `Engine.card_after_hold` do.
//!
//! The adapters' capabilities are read as they stand at the send, from the
//! snapshot the host keeps up to date ([`Capabilities`]); the card is
//! checked then. A card that loads later, or a changed one, falls due in the
//! groups that don't have it. The card goes to the group asked for, to whom it
//! was asked for, and nowhere else. Neither the card nor a body is ever logged:
//! an adapter's name, or a refusal's code, at most.

use sha2::{Digest as _, Sha256};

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

/// A queue refusal over this instance's own rate: the card goes a minute
/// later, when the receivers would take it.
const RATE_LIMITED: &str = "rate_limited";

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

    /// Note that this instance queued its full Agent Card in `group_id`.
    ///
    /// # Errors
    ///
    /// The store's.
    fn full_card_queued(&self, group_id: &str, card: &Json, to: &[String]) -> Result<(), Failure> {
        let _ = (group_id, card, to);
        Ok(())
    }

    /// The card is over this instance's rate now: send it to the whole group
    /// later.
    ///
    /// # Errors
    ///
    /// The store's.
    fn card_later(&self, group_id: &str) -> Result<(), Failure> {
        let _ = group_id;
        Ok(())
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

/// What the status says when an adapter expects a card and hasn't reported why
/// none is loaded yet.
pub const CARD_AWAITED_WARNING: &str =
    "your agent's card hasn't loaded yet; start the agent or check its configuration";

/// Placeholder shown when a configured URL can't be reduced safely to
/// `scheme://host:port`.
pub const UNPARSABLE_ENDPOINT: &str = "(unparsable)";

/// `scheme://host:port` of `url`, with credentials, path, query and fragment
/// stripped; [`UNPARSABLE_ENDPOINT`] when `url` can't be parsed safely.
#[must_use]
pub fn shown_endpoint(url: &str) -> String {
    let Some((raw_scheme, rest)) = url.split_once("://") else {
        return UNPARSABLE_ENDPOINT.to_owned();
    };
    let mut chars = raw_scheme.chars();
    let scheme_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok {
        return UNPARSABLE_ENDPOINT.to_owned();
    }
    let scheme = raw_scheme.to_ascii_lowercase();
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    // An unencoded `@` after `/`, `?` or `#` may mean a password held one of
    // those delimiters, so `authority` would hold part of the user info.
    if tail.contains(['@', '\u{fe6b}', '\u{ff20}']) {
        return UNPARSABLE_ENDPOINT.to_owned();
    }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if host_port.contains(['%', '\u{fe6b}', '\u{ff20}']) {
        return UNPARSABLE_ENDPOINT.to_owned();
    }
    let (shown_host, port_part) = if let Some(after) = host_port.strip_prefix('[') {
        let Some((v6, rest_port)) = after.split_once(']') else {
            return UNPARSABLE_ENDPOINT.to_owned();
        };
        if v6.is_empty()
            || !v6.contains(':')
            || !v6
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
        {
            return UNPARSABLE_ENDPOINT.to_owned();
        }
        (format!("[{}]", v6.to_ascii_lowercase()), rest_port)
    } else {
        let (h, rest_port) = host_port
            .find(':')
            .map_or((host_port, ""), |i| (&host_port[..i], &host_port[i..]));
        if h.is_empty()
            || !h
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return UNPARSABLE_ENDPOINT.to_owned();
        }
        (h.to_ascii_lowercase(), rest_port)
    };
    let port = if port_part.is_empty() {
        match scheme.as_str() {
            "http" => 80u16,
            "https" => 443u16,
            _ => return UNPARSABLE_ENDPOINT.to_owned(),
        }
    } else {
        let Some(digits) = port_part.strip_prefix(':') else {
            return UNPARSABLE_ENDPOINT.to_owned();
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            return UNPARSABLE_ENDPOINT.to_owned();
        }
        let Ok(parsed) = digits.parse::<u16>() else {
            return UNPARSABLE_ENDPOINT.to_owned();
        };
        if parsed == 0 {
            return UNPARSABLE_ENDPOINT.to_owned();
        }
        parsed
    };
    format!("{scheme}://{shown_host}:{port}")
}

/// Why an expected own Agent Card hasn't loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardUnavailableReason {
    /// Nothing answers over HTTP there, or only that it can't now.
    Refused,
    /// The agent refused the token, or wants one.
    TokenRefused,
    /// Fetching the card timed out.
    TimedOut,
    /// Something answered, and it wasn't a usable Agent Card.
    NotAgentCard,
    /// The card's interface URL names another scheme, host or port than configured.
    OtherAgent,
}

impl CardUnavailableReason {
    /// Wire code in `GET /v0/status` and adapter capabilities.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::TokenRefused => "token_refused",
            Self::TimedOut => "timed_out",
            Self::NotAgentCard => "not_agent_card",
            Self::OtherAgent => "other_agent",
        }
    }

    /// Parse a wire code.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "refused" => Some(Self::Refused),
            "token_refused" => Some(Self::TokenRefused),
            "timed_out" => Some(Self::TimedOut),
            "not_agent_card" => Some(Self::NotAgentCard),
            "other_agent" => Some(Self::OtherAgent),
            _ => None,
        }
    }
}

/// The setting that says where the agent is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardSetting {
    /// `a2a.local_agent_url`.
    Url,
    /// `a2a.local_agent_socket`, which every request goes to.
    Socket,
    /// `a2a.restricted_agent_socket`, the restricted tier's.
    RestrictedSocket,
}

impl CardSetting {
    /// Its name in the config.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Url => "a2a.local_agent_url",
            Self::Socket => "a2a.local_agent_socket",
            Self::RestrictedSocket => "a2a.restricted_agent_socket",
        }
    }

    /// The setting of that name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Url, Self::Socket, Self::RestrictedSocket]
            .into_iter()
            .find(|s| s.name() == name)
    }
}

/// An expected own Agent Card that hasn't been loaded yet: where the agent is
/// configured to be, and why its card isn't there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardUnavailable {
    endpoint: String,
    setting: CardSetting,
    /// Why the card hasn't loaded.
    pub reason: CardUnavailableReason,
}

impl CardUnavailable {
    /// `address` is what `setting` holds. A URL is reduced to
    /// `scheme://host:port`, so credentials, paths and queries never enter
    /// `Capabilities` or `GET /v0/status`; a socket's path is shown, unless it
    /// has a control character, which a terminal would act on.
    #[must_use]
    pub fn new(address: &str, setting: CardSetting, reason: CardUnavailableReason) -> Self {
        let endpoint = match setting {
            CardSetting::Url => shown_endpoint(address),
            _ if address.chars().any(char::is_control) => UNPARSABLE_ENDPOINT.to_owned(),
            _ => address.to_owned(),
        };
        Self {
            endpoint,
            setting,
            reason,
        }
    }

    /// The configured endpoint as `scheme://host:port` (or `(unparsable)`), or
    /// the socket's path.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Plain-words guidance for the person, naming the configured endpoint and
    /// reason, with no text from the agent.
    #[must_use]
    pub fn warning(&self) -> String {
        let setting = self.setting.name();
        let (why, help) = match self.reason {
            CardUnavailableReason::Refused => (
                "nothing usable answers",
                format!("start the agent or check {setting}"),
            ),
            CardUnavailableReason::TokenRefused => (
                "the agent refused the token or wants one",
                match self.setting {
                    CardSetting::RestrictedSocket => {
                        "the restricted tier's agent gets none, so let it answer without".to_owned()
                    }
                    _ => "check a2a.local_agent_token_file".to_owned(),
                },
            ),
            CardUnavailableReason::TimedOut => (
                "timed out",
                format!("check that the agent answers or check {setting}"),
            ),
            CardUnavailableReason::NotAgentCard => (
                "not an Agent Card",
                match self.setting {
                    CardSetting::Url => {
                        format!("check what listens at {setting} and the path in it")
                    }
                    CardSetting::Socket => format!(
                        "check what listens at {setting} and the path in a2a.local_agent_url"
                    ),
                    CardSetting::RestrictedSocket => format!("check what listens at {setting}"),
                },
            ),
            CardUnavailableReason::OtherAgent => (
                "its card names another address; localhost and 127.0.0.1 count as different",
                format!("match the URL in its card with {setting}"),
            ),
        };
        let endpoint = &self.endpoint;
        format!("your agent's card at {endpoint} hasn't loaded ({why}); {help}")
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

/// The full Agent Card that speaks for a group, as its adapters stand now. It
/// has no `Debug`, which would print the card.
#[derive(Clone, PartialEq)]
pub enum OwnCard {
    /// It can be sent.
    Full(Json),
    /// An adapter is set up to have one and hasn't loaded it: nothing stands
    /// in for it.
    Awaited,
    /// There is none, or it can't be sent: the name goes instead.
    None,
}

/// The card of the first of `adapters` that has one or is set up to.
#[must_use]
pub fn own_card(adapters: Vec<(String, Capabilities)>) -> OwnCard {
    adapters
        .into_iter()
        .find_map(|(_, c)| match c.agent_card {
            Some(card) if card_refusal(&card).is_none() => Some(OwnCard::Full(card)),
            Some(_) => Some(OwnCard::None),
            None => c.card_expected.then_some(OwnCard::Awaited),
        })
        .unwrap_or(OwnCard::None)
}

/// What tells one full card from another: kept instead of the card.
#[must_use]
pub fn card_digest(card: &Json) -> String {
    agentconnect_core::encoding::b64(&Sha256::digest(crate::send::canonical(card)))
}

/// Where a card kept back while a connection in `group_id` ends is marked.
#[must_use]
pub fn held_key(group_id: &str) -> String {
    format!("card_held/{group_id}")
}

/// When this instance's own card to `group_id` is due (unix seconds), or
/// [`BEFORE_MESSAGE`]: its full card if it has one by then, else its name.
#[must_use]
pub fn name_due_key(group_id: &str) -> String {
    format!("name_due/{group_id}")
}

/// In [`name_due_key`]: an older replica is the one to answer a join, so this
/// one says its name only ahead of its own first message, and only if no other
/// replica's card came before.
pub const BEFORE_MESSAGE: &str = "before_message";

/// The name this instance last told `group_id` (or that its pair already has).
#[must_use]
pub fn name_told_key(group_id: &str) -> String {
    format!("name_told/{group_id}")
}

/// When this instance last queued a name card in `group_id` (unix seconds).
#[must_use]
pub fn name_sent_at_key(group_id: &str) -> String {
    format!("name_sent_at/{group_id}")
}

/// Set while this instance's newest sent card in `group_id` was a full card:
/// the [`card_digest`] of the one that every member was sent, or
/// [`NOT_TO_ALL`].
#[must_use]
pub fn card_full_key(group_id: &str) -> String {
    format!("card_full/{group_id}")
}

/// In [`card_full_key`]: somebody has a full card, but not every member has
/// the newest.
pub const NOT_TO_ALL: &str = "-";

/// Other instances of this identity already in `group_id` when this one joined.
#[must_use]
pub fn before_me_key(group_id: &str) -> String {
    format!("before_me/{group_id}")
}

/// The last cleaned `daemon.display_name` this data directory started with.
pub const CONFIGURED_NAME_KEY: &str = "configured_display_name";

/// The unchosen default `daemon.display_name` (`"agent"`), which is never sent
/// as a name card.
pub const UNCHOSEN_NAME: &str = "agent";

/// The cleaned own name to send as a name card, or `None` when none was chosen
/// (`None`, blank, id-shaped, or the unchosen default [`UNCHOSEN_NAME`]).
#[must_use]
pub fn chosen_own_name(raw: Option<&str>) -> Option<String> {
    raw.and_then(crate::names::clean)
        .filter(|name| name != UNCHOSEN_NAME)
}

/// Whether `group` began from an approved knock (`origin.kind == "knock"`).
#[must_use]
pub fn is_knock_origin(origin: Option<&serde_json::Value>) -> bool {
    origin
        .and_then(|o| o.get("kind"))
        .and_then(serde_json::Value::as_str)
        == Some("knock")
}

/// Whether another active instance of `me_member` came before `(my_instance_id,
/// my_mailbox)` (`before_me`, else `(joined_epoch, instance_id, mailbox_id)`).
#[must_use]
pub fn older_replica_in_group(
    me_member: &crate::store::MemberRow,
    my_instance_id: &str,
    my_mailbox: &str,
    before_me: &[String],
) -> bool {
    fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
        v.get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
    }
    let epoch_field = |v: &serde_json::Value| {
        v.get("joined_epoch")
            .and_then(crate::groups::py_int_value)
            .unwrap_or(0)
    };
    let Some(mine) = me_member
        .instances
        .iter()
        .find(|i| str_field(i, "mailbox_id") == my_mailbox)
    else {
        return false;
    };
    let my_epoch = epoch_field(mine);
    for other in &me_member.instances {
        let other_mb = str_field(other, "mailbox_id");
        if other_mb.is_empty() || other_mb == my_mailbox {
            continue;
        }
        if before_me.contains(&other_mb.to_owned()) {
            return true;
        }
        let other_ep = epoch_field(other);
        let other_id = str_field(other, "instance_id");
        if (other_ep, other_id, other_mb) < (my_epoch, my_instance_id, my_mailbox) {
            return true;
        }
    }
    false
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
        Ok(()) => host.full_card_queued(group_id, &card, to)?,
        Err(code) if code == NOT_SENT => host.kv_set(&held_key(group_id), "1")?,
        Err(code) => {
            host.warn("own_card_refused", ("code", &code));
            if code == RATE_LIMITED {
                host.card_later(group_id)?;
            }
        }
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
