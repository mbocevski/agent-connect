//! What a received application message becomes for the adapters, and the
//! safety policy's decision on it (`Engine._make_delivery`; SPEC §7.2,
//! §9.3, §10.2, §10.3).
//!
//! In order: the inner message's shape is checked before anything reads
//! it; the facts the rates depend on are read (the hop, whether this
//! instance is addressed, the task request a task update answers); a
//! connection that is ending drops it; the policy admits it, counting it
//! against the sender's rates whatever happens after; only then does a
//! failure reading the facts become the message's own; the policy decides;
//! a floor grant the facts of its epoch don't allow is ignored; and a
//! message that isn't dropped leaves its hop, the request it asks, the loop
//! guard's reset and its trigger behind, and becomes a delivery in the
//! Python's `Delivery.to_json` shape, keys in the Python's order.
//!
//! The delivery's text is what the inbox keeps, so its keys keep the
//! Python's order: the delivery's fields in their declared order, and the
//! inner message as it was received. A control's or card's body reshaped
//! by its schema ([`schemas::normalize`]) has its keys in their sorted
//! order, where the Python's schemas keep their own: the length is the
//! same, the order differs until the schemas keep order too.

use serde_json::{Map, Value};

use crate::admissions::Instance;
use crate::inbound::Failure;
use crate::limits::{self, KNOWN_KINDS, MAX_DEPTH, MAX_TASK_ID};
use crate::policy::{
    Decision, HUMAN_ONLY_KINDS, Inbound, NO_TURN_KINDS, NON_CONTENT_KINDS, TERMINAL_STATES, Verdict,
};
use crate::pyjson::{self, Json};
use crate::schemas;
use crate::store::cards::Named;

/// The kinds that ask this instance for something (`REQUEST_KINDS`).
pub const REQUEST_KINDS: [&str; 2] = ["a2a.message", "a2a.task_cancel"];

/// The facts the rates depend on (`Engine._task_facts`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskFacts {
    /// The SPEC §10.3 hop.
    pub hop: u64,
    /// Whether the floor rules trigger this instance.
    pub addressed: bool,
    /// The task request a task update answers, if any.
    pub granting: Option<String>,
    /// The state it moves that task to.
    pub state: Option<String>,
    /// Whether it enters a state the requester acts on, for the first time.
    pub trigger: bool,
}

/// What the message became.
#[derive(Clone, PartialEq)]
pub struct Made {
    /// The delivery, as the inbox keeps it; `None`: dropped.
    pub delivery: Option<Json>,
    /// The policy's decision.
    pub decision: Decision,
    /// The inner kind, for the audit: a known kind, `unknown`, or empty
    /// when it has none.
    pub kind: String,
    /// The hop the loop guard acts on; `None` for a human's message.
    pub hop: Option<u64>,
    /// What a name card did to the name that is shown, for the audit.
    pub names: Option<Named>,
}

crate::redact::redacting_debug!(Made {
    shown: [decision, kind, hop],
    hidden: [delivery, names],
});

/// The runtime's side of [`make`].
pub trait Making {
    /// The group's id.
    fn group_id(&self) -> &str;
    /// This instance's identity.
    fn me(&self) -> &str;
    /// The group's owner.
    fn owner(&self) -> Option<String>;
    /// The group's purpose (the delivery's `scope`).
    fn purpose(&self) -> String;
    /// The loop guard's limit for the group.
    fn max_turns(&self) -> u64;
    /// The hop of a message dropped as malformed, for the loop guard, which
    /// remembers it.
    fn dropped_hop(&self, msg_id: &str, inner: &Map<String, Value>) -> Option<u64>;
    /// The facts the rates depend on.
    ///
    /// # Errors
    ///
    /// Reading them failed: the message is counted all the same, then fails.
    fn task_facts(
        &self,
        identity: &str,
        instance: &str,
        inner: &Map<String, Value>,
    ) -> Result<TaskFacts, Failure>;
    /// The sender's connection is ending: the drop, if so.
    fn ending(&self, identity: &str, instance: &str) -> Option<Decision>;
    /// The policy's admission: a drop, or `None`.
    fn admit(&self, m: &Inbound) -> Option<Decision>;
    /// The policy's decision, after admission.
    fn inbound(&self, m: &Inbound) -> Decision;
    /// Whether an Agent Card differs from the one kept.
    fn card_changed(&self, identity: &str, inner: &Map<String, Value>) -> bool;
    /// The hold of which this Agent Card is a copy: the newest of `sender`'s
    /// that waits for approval.
    fn card_held(
        &self,
        sender: &Instance,
        msg_id: &str,
        inner: &Map<String, Value>,
    ) -> Option<String>;
    /// A copy of the card in `hold_id` came: its approval window starts again.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn renew_hold(&self, hold_id: &str) -> Result<(), Failure>;
    /// The name in a card of `sender` that nobody has to approve
    /// ([`crate::store::cards::received`]). What it did to the name shown;
    /// `None` if it isn't of a device in the group.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn record_card_name(
        &self,
        sender: &Instance,
        msg_id: &str,
        name: &str,
        name_card: bool,
    ) -> Result<Option<Named>, Failure>;
    /// An unusable card's problem, or empty. `plaintext` is the message as
    /// received, so the card's body is read in its keys' order.
    fn card_problem(&self, inner: &Map<String, Value>, plaintext: &[u8]) -> String;
    /// Whether the floor ignores a grant the facts of its epoch don't allow.
    fn floor_ignores(
        &self,
        epoch: u64,
        identity: &str,
        instance: &str,
        inner: &Map<String, Value>,
    ) -> bool;
    /// Whether the message, at `hop`, belongs to an episode that a person's
    /// resume has ended (SPEC §10.3): past the limit, or the guard's pause.
    fn late(&self, inner: &Map<String, Value>, hop: u64) -> bool;
    /// Remember what a message that was dropped counts for
    /// ([`crate::groups::remembered`]): the guard goes by what was received,
    /// whether or not the policy accepted it.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn record_dropped(&self, msg_id: &str, hop: i64) -> Result<(), Failure>;
    /// Remember the message's hop, as for a dropped one.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn record_hop(&self, msg_id: &str, hop: i64) -> Result<(), Failure>;
    /// Remember a request addressed to this instance.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn record_asked(
        &self,
        msg_id: &str,
        task_id: Option<&str>,
        sender: &str,
    ) -> Result<(), Failure>;
    /// A human's resume resets the loop guard.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn reset_loop_guard(&self) -> Result<(), Failure>;
    /// A received `control.pause` records the sender's pause claim.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn pause_group(&self, by: &str, reason: &str) -> Result<(), Failure>;
    /// The message triggers this instance's agent.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn triggered(&self, hop: u64, msg_id: &str, identity: &str) -> Result<(), Failure>;
    /// A task update enters a state the requester acts on.
    ///
    /// # Errors
    ///
    /// The store's failure.
    fn task_entered(
        &self,
        granting: &str,
        identity: &str,
        state: &str,
        terminal: bool,
    ) -> Result<(), Failure>;
    /// Whether the sending instance counts as verified (SPEC §11.5).
    fn verified(&self, sender: &Instance) -> bool;
    /// Whether it doesn't, though another instance of its identity does
    /// (`None`: unknown).
    fn new_since_verified(&self, sender: &Instance) -> Option<bool>;
    /// The sender's display name.
    fn display_name(&self, identity: &str) -> Option<String>;
    /// What to carry for a verified sender whose name changed or wasn't
    /// recorded: `(name_when_verified, verified_name_recorded)`.
    fn sender_name_view(&self, _sender: &Instance, _verified: bool) -> (Option<String>, bool) {
        (None, true)
    }
    /// The sender's trust state and the anchor that connected it.
    fn trust_of(&self, identity: &str, verified: bool) -> (String, Option<String>);
    /// The group's trust state, for the delivery.
    fn trust_state(&self) -> Json;
    /// Whether adapters frame the text as untrusted.
    fn frame_text(&self) -> bool;
}

fn s(v: &str) -> Json {
    Json::String(v.to_owned())
}

fn opt(v: Option<String>) -> Json {
    v.map_or(Json::Null, Json::String)
}

/// The task an own request names: a follow-up's `taskId`, a cancel's `id`
/// (`_request_task`).
pub(crate) fn request_task<'a>(kind: &str, body: &'a Map<String, Value>) -> Option<&'a str> {
    let key = if kind == "a2a.task_cancel" {
        "id"
    } else {
        "taskId"
    };
    body.get(key)
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty() && t.chars().count() <= MAX_TASK_ID)
}

/// Apply the safety policy to a received application message
/// (`Engine._make_delivery`).
///
/// # Errors
///
/// A failure reading its facts (after it was counted), or one recording
/// what it left behind.
#[allow(clippy::too_many_lines)] // one flow, as the Python's
pub fn make<M: Making + ?Sized>(
    m: &M,
    msg_id: &str,
    event: &Value,
    plaintext: &[u8],
    replayed: bool,
) -> Result<Made, Failure> {
    let drop = |reason: &str| Decision::drop(reason);
    // SPEC §7.2: bounded before anything else reads the message.
    let Some(inner) = limits::parse_inner(plaintext) else {
        return Ok(Made {
            delivery: None,
            decision: drop("malformed"),
            kind: String::new(),
            hop: None,
            names: None,
        });
    };
    let Some(raw_kind) = inner.get("kind").and_then(Value::as_str) else {
        return Ok(Made {
            delivery: None,
            decision: drop("malformed"),
            kind: String::new(),
            hop: None,
            names: None,
        });
    };
    // The kind is peer text: only the ones the protocol defines are kept.
    let kind = if KNOWN_KINDS.contains(&raw_kind) {
        raw_kind
    } else {
        "unknown"
    }
    .to_owned();
    let no_turn = NO_TURN_KINDS.contains(&raw_kind);
    if limits::inner_problem(&inner).is_some() {
        let hop = (!no_turn).then(|| m.dropped_hop(msg_id, &inner)).flatten();
        return Ok(Made {
            delivery: None,
            decision: drop("malformed"),
            kind,
            hop,
            names: None,
        });
    }
    let identity = event["sender"]["identity"].as_str().unwrap_or_default();
    let instance = event["sender"]["instance_id_hex"]
        .as_str()
        .unwrap_or_default();
    // A u32: inner_problem passed.
    let claimed = inner.get("hop").and_then(Value::as_u64).unwrap_or(0);
    let (facts, failure) = match m.task_facts(identity, instance, &inner) {
        Ok(facts) => (facts, None),
        Err(e) => (
            TaskFacts {
                hop: claimed,
                addressed: false,
                granting: None,
                state: None,
                trigger: false,
            },
            Some(e),
        ),
    };
    let requested = facts.granting.is_some();
    let name_card = crate::policy::is_name_card(&inner);
    // SPEC §10.3: what an ended episode left behind doesn't pause the group
    // again; what is no turn never counts toward the guard.
    let late = !no_turn && m.late(&inner, facts.hop);
    let known = crate::groups::remembered(&inner, facts.hop, late);
    let counts = !no_turn && !late && inner.get("origin").and_then(Value::as_str) != Some("human");
    let guard_hop = counts.then_some(facts.hop);
    let mut message = Inbound {
        group_id: m.group_id().to_owned(),
        sender: identity.to_owned(),
        instance: instance.to_owned(),
        inner: inner.clone(),
        size: plaintext.len(),
        owner: m.owner(),
        hop: facts.hop,
        max_turns: m.max_turns(),
        addressed: facts.addressed,
        replayed,
        name_card,
        card_changed: false,
        card_held: false,
        card_problem: String::new(),
        requested,
        progress: requested && !facts.trigger,
        trigger: facts.trigger,
        admitted: false,
    };
    // SPEC §10.2 next, so every message counts against the rates.
    if let Some(refused) = m.ending(identity, instance).or_else(|| m.admit(&message)) {
        let group = crate::log::hid_str(Some(m.group_id()));
        tracing::info!(group = %group, reason = %refused.reason, "message_dropped");
        if !no_turn {
            m.record_dropped(msg_id, known)?;
        }
        return Ok(Made {
            delivery: None,
            decision: refused,
            kind,
            hop: guard_hop,
            names: None,
        });
    }
    if let Some(failure) = failure {
        return Err(failure);
    }
    let sender = Instance {
        identity: identity.to_owned(),
        instance_id: instance.to_owned(),
        mailbox_id: event["sender"]["mailbox_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    };
    let mut copy_of = None;
    if !name_card {
        message.card_changed = m.card_changed(identity, &inner);
        if message.card_changed {
            copy_of = m.card_held(&sender, msg_id, &inner);
        }
        message.card_held = copy_of.is_some();
        message.card_problem = m.card_problem(&inner, plaintext);
    }
    message.admitted = true;
    let mut decision = m.inbound(&message);
    if decision.verdict != Verdict::Drop
        && raw_kind == "control.floor"
        && m.floor_ignores(
            event["epoch"].as_u64().unwrap_or(0),
            identity,
            instance,
            &inner,
        )
    {
        // SPEC §9.3: a grant its epoch's facts don't allow is ignored,
        // silently, after the rates counted it.
        decision = drop("floor_ignored");
    }
    if decision.verdict == Verdict::Drop {
        let group = crate::log::hid_str(Some(m.group_id()));
        tracing::info!(group = %group, reason = %decision.reason, "message_dropped");
        if !no_turn {
            m.record_dropped(msg_id, known)?;
        }
        if decision.reason == "card_pending"
            && let Some(hold_id) = &copy_of
        {
            m.renew_hold(hold_id)?;
        }
        return Ok(Made {
            delivery: None,
            decision,
            kind,
            hop: guard_hop,
            names: None,
        });
    }
    let empty = Map::new();
    let body = inner
        .get("body")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    if name_card {
        let name = body.get("name").and_then(Value::as_str).unwrap_or_default();
        return Ok(Made {
            delivery: None,
            decision,
            kind,
            hop: None,
            names: m.record_card_name(&sender, msg_id, name, true)?,
        });
    }
    let hop = facts.hop;
    if !no_turn {
        m.record_hop(msg_id, known)?;
    }
    if REQUEST_KINDS.contains(&raw_kind) && facts.addressed && identity != m.me() {
        m.record_asked(msg_id, request_task(raw_kind, body), identity)?;
    }
    if HUMAN_ONLY_KINDS.contains(&raw_kind) {
        m.reset_loop_guard()?;
    }
    if raw_kind == "control.pause"
        && !(late && crate::groups::is_guard_pause(&inner))
        && let Some(reason) = body.get("reason").and_then(Value::as_str)
    {
        let by = if identity == m.me() { "self" } else { identity };
        m.pause_group(by, reason)?;
    }
    if decision.verdict == Verdict::Deliver {
        m.triggered(hop, msg_id, identity)?;
    }
    // A held message triggers once approved if it would trigger now: never a
    // card, which is context whoever approves it.
    let triggers = decision.verdict == Verdict::Deliver
        || (decision.verdict == Verdict::HoldForApproval
            && !NON_CONTENT_KINDS.contains(&raw_kind)
            && facts.addressed
            && hop <= m.max_turns());
    if let (Some(granting), true, true) = (&facts.granting, facts.trigger, triggers) {
        let state = facts.state.clone().unwrap_or_else(|| "None".into());
        let terminal = TERMINAL_STATES.contains(&state.as_str());
        m.task_entered(granting, identity, &state, terminal)?;
    }
    if raw_kind == "a2a.agent_card"
        && decision.delivered()
        && let Some(name) = body.get("name").and_then(Value::as_str)
    {
        m.record_card_name(&sender, msg_id, name, false)?;
    }
    // The inner message as received, keys in order; a schema's reshaped
    // body in its place.
    let mut ordered = pyjson::loads(plaintext, MAX_DEPTH).unwrap_or(Json::Null);
    let mut body_json = match ordered.get("body") {
        Some(b @ Json::Object(_)) => b.clone(),
        _ => Json::Object(Vec::new()),
    };
    // Every schema kind's body is the shaped one, even when it equals what
    // was received (the Python tests `shaped is not body`, and a schema
    // always shapes a new dict): a missing body is added last.
    if schemas::has_schema(raw_kind)
        && let Some(shaped) = schemas::normalize_ordered(raw_kind, &body_json)
    {
        // In the order the Python schema lays it out, not a sorted map's.
        body_json = shaped;
        if let Json::Object(members) = &mut ordered {
            match members.iter_mut().find(|(k, _)| k == "body") {
                Some(member) => member.1 = body_json.clone(),
                None => members.push(("body".into(), body_json.clone())),
            }
        }
    }
    let verified = m.verified(&sender);
    let (trust, anchor) = m.trust_of(identity, verified);
    let to = match inner.get("to") {
        Some(Value::Array(to)) => to
            .iter()
            .map(|t| s(t.as_str().unwrap_or_default()))
            .collect(),
        _ => vec![s("*")],
    };
    let origin = if inner.get("origin").and_then(Value::as_str) == Some("human") {
        "human"
    } else {
        "agent"
    };
    let (name_when_verified, verified_name_recorded) = m.sender_name_view(&sender, verified);
    let mut sender_fields = vec![
        ("identity".into(), s(identity)),
        ("instance_id".into(), s(instance)),
        ("display_name".into(), opt(m.display_name(identity))),
        ("verified".into(), Json::Bool(verified)),
        ("trust".into(), s(&trust)),
        ("anchor".into(), opt(anchor)),
        (
            "new_since_verified".into(),
            m.new_since_verified(&sender).map_or(Json::Null, Json::Bool),
        ),
        (
            "short_id".into(),
            s(&crate::names::identity_short_id(identity).unwrap_or_default()),
        ),
    ];
    if let Some(was) = name_when_verified {
        sender_fields.push(("name_when_verified".into(), s(&was)));
    }
    if !verified_name_recorded {
        sender_fields.push(("verified_name_recorded".into(), Json::Bool(false)));
    }
    let delivery = Json::Object(vec![
        ("group_id".into(), s(m.group_id())),
        ("msg_id".into(), s(msg_id)),
        ("kind".into(), s(raw_kind)),
        ("body".into(), body_json),
        ("sender".into(), Json::Object(sender_fields)),
        ("to".into(), Json::Array(to)),
        ("addressed_to_me".into(), Json::Bool(triggers)),
        ("scope".into(), s(&m.purpose())),
        ("trust_state".into(), m.trust_state()),
        ("origin".into(), s(origin)),
        ("hop".into(), Json::Number(hop.into())),
        ("inner".into(), ordered),
        ("untrusted".into(), Json::Bool(true)),
        ("frame_text".into(), Json::Bool(m.frame_text())),
        ("tier".into(), Json::Null),
    ]);
    Ok(Made {
        delivery: Some(delivery),
        decision,
        kind,
        hop: guard_hop,
        names: None,
    })
}
