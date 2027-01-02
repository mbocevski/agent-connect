//! The safety policy's decisions (SPEC §10), without the store
//! (`agentconnect.policy`).
//!
//! Every decrypted message goes through [`Policy::inbound`] and every
//! message the agent sends through [`Policy::outbound`]; each returns a
//! [`Decision`]: `deliver`, `deliver_as_context`, `hold_for_approval` or
//! `drop`, with a reason. Here the decisions are pure: the settings, the
//! rate windows and the held-message queue are passed in, so the runtime
//! keeps them in its store (phase 2) and these functions only decide.
//!
//! Settings are the `[policy]` knobs ([`KNOBS`]), with per-group overrides
//! and, for the limits, per-sender overrides.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Map, Value};

use crate::limits::{
    DEFAULT_MAX_FILE_BYTES, GROUP_PER_MINUTE, GROUP_TASK_PER_MINUTE, IDENTITY_RATE_MULTIPLE,
    Limits, MAX_MESSAGE_BYTES, MAX_TASK_ID, RateLimiter, SENDER_PER_MINUTE, TASK_PER_MINUTE,
    TASK_UPDATE_KINDS, content_problem,
};

/// SPEC §7.3: controls only a human-originated message may carry.
pub const HUMAN_ONLY_KINDS: [&str; 1] = ["control.resume"];
/// What `require_approval` holds: content from (or for) an agent.
pub const HOLDABLE_KINDS: [&str; 4] = [
    "a2a.message",
    "a2a.task_status",
    "a2a.task_artifact",
    "a2a.task_cancel",
];
/// The kinds with a schema and no content (`agentconnect.schemas`): the
/// controls and Agent Cards. They never trigger the agent.
pub const NON_CONTENT_KINDS: [&str; 8] = [
    "control.leave",
    "control.resume",
    "control.close",
    "control.floor",
    "control.pause",
    "control.capabilities",
    "control.beacon",
    "a2a.agent_card",
];
/// The kinds that are no agent turn (SPEC §10.3): the runtime sends them by
/// itself, and nothing in them triggers an agent ([`NON_CONTENT_KINDS`]). The
/// loop guard neither counts nor remembers them, sent or received.
pub const NO_TURN_KINDS: [&str; 3] = ["a2a.agent_card", "control.beacon", "control.capabilities"];
/// The values of `require_approval`.
pub const APPROVAL_MODES: [&str; 4] = ["off", "inbound", "outbound", "both"];
/// The settings' defaults that are also read where a stored setting is
/// missing: `violation_threshold`, `violation_window_secs` and
/// `transcript_retention_days`.
pub const DEFAULT_VIOLATION_THRESHOLD: i64 = 10;
/// See [`DEFAULT_VIOLATION_THRESHOLD`].
pub const DEFAULT_VIOLATION_WINDOW_SECS: i64 = 600;
/// See [`DEFAULT_VIOLATION_THRESHOLD`].
pub const DEFAULT_TRANSCRIPT_RETENTION_DAYS: i64 = 7;
/// SPEC §6.6.3 step 7: waiting knocks per door, at most.
pub const MAX_PENDING_KNOCKS: u64 = 32;

/// What happens to one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Hand it to the adapter, triggering the agent.
    Deliver,
    /// Hand it over with `addressed_to_me: false`.
    DeliverAsContext,
    /// Keep it until the human approves it.
    HoldForApproval,
    /// Never deliver (or send) it.
    Drop,
}

impl Verdict {
    /// Its name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Deliver => "deliver",
            Verdict::DeliverAsContext => "deliver_as_context",
            Verdict::HoldForApproval => "hold_for_approval",
            Verdict::Drop => "drop",
        }
    }
}

/// What happens to one message, and why (`reason` is empty for a plain
/// deliver).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The verdict.
    pub verdict: Verdict,
    /// Why.
    pub reason: String,
}

impl Decision {
    /// Deliver, triggering the agent.
    #[must_use]
    pub fn deliver() -> Self {
        Self {
            verdict: Verdict::Deliver,
            reason: String::new(),
        }
    }

    /// Deliver as context, for `reason`.
    #[must_use]
    pub fn as_context(reason: &str) -> Self {
        Self {
            verdict: Verdict::DeliverAsContext,
            reason: reason.to_owned(),
        }
    }

    /// Hold for approval, for `reason`.
    #[must_use]
    pub fn hold(reason: &str) -> Self {
        Self {
            verdict: Verdict::HoldForApproval,
            reason: reason.to_owned(),
        }
    }

    /// Drop, for `reason`.
    #[must_use]
    pub fn drop(reason: &str) -> Self {
        Self {
            verdict: Verdict::Drop,
            reason: reason.to_owned(),
        }
    }

    /// Whether the adapter gets it now (triggering or as context).
    #[must_use]
    pub fn delivered(&self) -> bool {
        matches!(self.verdict, Verdict::Deliver | Verdict::DeliverAsContext)
    }
}

/// An invalid setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PolicyError(pub String);

/// The type and bounds of one knob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnobKind {
    /// An integer from `lo` to `hi`.
    Int {
        /// The least.
        lo: i64,
        /// The most.
        hi: i64,
    },
    /// A boolean.
    Bool,
    /// One of the strings.
    Choice(&'static [&'static str]),
}

/// One setting: its `[policy]` key, type and bounds, default, and whether
/// one sender may have its own value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Knob {
    /// The `[policy]` key.
    pub name: &'static str,
    /// Its type and bounds.
    pub kind: KnobKind,
    /// May be overridden for one sender.
    pub per_sender: bool,
}

impl Knob {
    /// `value` if it is valid for this knob, with the Python's message
    /// otherwise.
    ///
    /// # Errors
    ///
    /// [`PolicyError`].
    pub fn check(&self, value: &Value) -> Result<Value, PolicyError> {
        let name = self.name;
        match self.kind {
            KnobKind::Int { lo, hi } => {
                let Some(n) = value.as_i64().filter(|_| !value.is_f64()) else {
                    // A u64 past i64 is an int to Python: it is out of bounds.
                    if value.is_u64() {
                        return Err(PolicyError(format!("{name} must be {lo}..{hi}")));
                    }
                    return Err(PolicyError(format!("{name} must be int")));
                };
                if !(lo..=hi).contains(&n) {
                    return Err(PolicyError(format!("{name} must be {lo}..{hi}")));
                }
            }
            KnobKind::Bool if !value.is_boolean() => {
                return Err(PolicyError(format!("{name} must be bool")));
            }
            KnobKind::Bool => {}
            KnobKind::Choice(choices) => {
                let Some(s) = value.as_str() else {
                    return Err(PolicyError(format!("{name} must be str")));
                };
                if !choices.contains(&s) {
                    return Err(PolicyError(format!(
                        "{name} must be one of {}",
                        choices.join(", ")
                    )));
                }
            }
        }
        Ok(value.clone())
    }
}

/// A knob: `int` with its bounds, or `flag`, and whether one sender may
/// have its own value. (A macro, not `const fn`s: those would be code that
/// only runs at compile time.)
macro_rules! knob {
    (int $name:literal, $lo:expr, $hi:expr, $per_sender:literal) => {
        Knob {
            name: $name,
            #[allow(clippy::cast_possible_wrap)]
            kind: KnobKind::Int {
                lo: $lo as i64,
                hi: $hi as i64,
            },
            per_sender: $per_sender,
        }
    };
    (flag $name:literal, $per_sender:literal) => {
        Knob {
            name: $name,
            kind: KnobKind::Bool,
            per_sender: $per_sender,
        }
    };
}

/// Every setting, in the Python's order.
pub const KNOBS: [Knob; 23] = [
    knob!(int "max_message_bytes", 1024, MAX_MESSAGE_BYTES, true),
    knob!(int "sender_per_minute", 1, SENDER_PER_MINUTE, true),
    knob!(int "group_per_minute", 1, GROUP_PER_MINUTE, false),
    knob!(int "identity_rate_multiple", 1, IDENTITY_RATE_MULTIPLE, false),
    knob!(int "task_per_minute", 1, TASK_PER_MINUTE, true),
    knob!(int "group_task_per_minute", 1, GROUP_TASK_PER_MINUTE, false),
    knob!(flag "allow_files", true),
    knob!(int "max_file_bytes", 1, MAX_MESSAGE_BYTES, true),
    knob!(flag "frame_text", false),
    Knob {
        name: "require_approval",
        kind: KnobKind::Choice(&APPROVAL_MODES),
        per_sender: false,
    },
    knob!(int "approval_ttl_secs", 60, 604_800, false),
    knob!(int "max_held_per_group", 1, 100, false),
    knob!(int "max_held_per_sender", 1, 20, false),
    knob!(int "max_held_bytes", 1024, 8 * 1024 * 1024, false),
    knob!(int "max_held_bytes_per_sender", 1024, 1024 * 1024, false),
    knob!(int "task_approval_window_secs", 1, 3600, false),
    knob!(int "violation_threshold", 1, 1000, false),
    knob!(int "violation_window_secs", 60, 86_400, false),
    knob!(flag "transcript", false),
    knob!(int "transcript_retention_days", 1, 365, false),
    knob!(int "transcript_max_rows", 1, 10_000, false),
    knob!(int "transcript_max_rows_per_sender", 1, 1000, false),
    knob!(int "transcript_max_group_bytes", 65_536, 16 * 1024 * 1024, false),
];

/// The knob named `name`.
#[must_use]
pub fn knob(name: &str) -> Option<&'static Knob> {
    KNOBS.iter().find(|k| k.name == name)
}

/// Python's `repr` of a string, for the messages that quote one.
fn python_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Validate `{knob: value}`; `null` (with `clear`) removes an override.
/// With `sender`, only the per-sender knobs are allowed.
///
/// # Errors
///
/// [`PolicyError`] for the first key that fails, in key order.
pub fn check_changes(
    raw: &Map<String, Value>,
    sender: bool,
    clear: bool,
) -> Result<Map<String, Value>, PolicyError> {
    let mut out = Map::new();
    for (name, value) in raw {
        let Some(k) = knob(name) else {
            return Err(PolicyError(format!(
                "unknown setting {}",
                python_repr(name)
            )));
        };
        if sender && !k.per_sender {
            return Err(PolicyError(format!("{name} can't be set for one sender")));
        }
        let checked = if value.is_null() && clear {
            Value::Null
        } else {
            k.check(value)?
        };
        out.insert(name.clone(), checked);
    }
    Ok(out)
}

/// A group's stored overrides after `changes` (validated by
/// [`check_changes`]) for the group or for `sender`.
#[must_use]
pub fn apply_changes(
    overrides: &Map<String, Value>,
    changes: &Map<String, Value>,
    sender: Option<&str>,
) -> Map<String, Value> {
    let mut out: Map<String, Value> = overrides
        .iter()
        .filter(|(k, _)| *k != "senders")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut senders: BTreeMap<String, Map<String, Value>> = overrides
        .get("senders")
        .and_then(Value::as_object)
        .map_or_else(BTreeMap::new, |s| {
            s.iter()
                .map(|(k, v)| (k.clone(), v.as_object().cloned().unwrap_or_default()))
                .collect()
        });
    let target = match sender {
        None => &mut out,
        Some(s) => senders.entry(s.to_owned()).or_default(),
    };
    for (name, value) in changes {
        if value.is_null() {
            target.remove(name);
        } else {
            target.insert(name.clone(), value.clone());
        }
    }
    senders.retain(|_, v| !v.is_empty());
    if !senders.is_empty() {
        out.insert(
            "senders".to_owned(),
            Value::Object(
                senders
                    .into_iter()
                    .map(|(k, v)| (k, Value::Object(v)))
                    .collect(),
            ),
        );
    }
    out
}

/// The effective settings of one group: every knob's value, and the
/// per-sender overrides of the limits (identity to `{knob: value}`).
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    values: BTreeMap<&'static str, Value>,
    /// Per-sender overrides of the limits.
    pub senders: BTreeMap<String, Map<String, Value>>,
}

impl Default for Settings {
    fn default() -> Self {
        let values = [
            ("max_message_bytes", Value::from(MAX_MESSAGE_BYTES)),
            ("sender_per_minute", Value::from(SENDER_PER_MINUTE)),
            ("group_per_minute", Value::from(GROUP_PER_MINUTE)),
            (
                "identity_rate_multiple",
                Value::from(IDENTITY_RATE_MULTIPLE),
            ),
            ("task_per_minute", Value::from(TASK_PER_MINUTE)),
            ("group_task_per_minute", Value::from(GROUP_TASK_PER_MINUTE)),
            ("allow_files", Value::from(false)),
            ("max_file_bytes", Value::from(DEFAULT_MAX_FILE_BYTES)),
            ("frame_text", Value::from(true)),
            ("require_approval", Value::from("off")),
            ("approval_ttl_secs", Value::from(3600)),
            ("max_held_per_group", Value::from(100)),
            ("max_held_per_sender", Value::from(20)),
            ("max_held_bytes", Value::from(8 * 1024 * 1024)),
            ("max_held_bytes_per_sender", Value::from(1024 * 1024)),
            ("task_approval_window_secs", Value::from(600)),
            (
                "violation_threshold",
                Value::from(DEFAULT_VIOLATION_THRESHOLD),
            ),
            (
                "violation_window_secs",
                Value::from(DEFAULT_VIOLATION_WINDOW_SECS),
            ),
            ("transcript", Value::from(false)),
            (
                "transcript_retention_days",
                Value::from(DEFAULT_TRANSCRIPT_RETENTION_DAYS),
            ),
            ("transcript_max_rows", Value::from(10_000)),
            ("transcript_max_rows_per_sender", Value::from(1000)),
            ("transcript_max_group_bytes", Value::from(16 * 1024 * 1024)),
        ];
        Self {
            values: values.into_iter().collect(),
            senders: BTreeMap::new(),
        }
    }
}

const LIMIT_FIELDS: [&str; 8] = [
    "max_message_bytes",
    "sender_per_minute",
    "group_per_minute",
    "identity_rate_multiple",
    "task_per_minute",
    "group_task_per_minute",
    "allow_files",
    "max_file_bytes",
];

fn set_limit(limits: &mut Limits, name: &str, value: &Value) {
    let n = || value.as_u64().and_then(|n| usize::try_from(n).ok());
    match (name, n(), value.as_bool()) {
        ("max_message_bytes", Some(n), _) => limits.max_message_bytes = n,
        ("sender_per_minute", Some(n), _) => limits.sender_per_minute = n,
        ("group_per_minute", Some(n), _) => limits.group_per_minute = n,
        ("identity_rate_multiple", Some(n), _) => limits.identity_rate_multiple = n,
        ("task_per_minute", Some(n), _) => limits.task_per_minute = n,
        ("group_task_per_minute", Some(n), _) => limits.group_task_per_minute = n,
        ("max_file_bytes", Some(n), _) => limits.max_file_bytes = n,
        ("allow_files", _, Some(b)) => limits.allow_files = b,
        _ => {}
    }
}

impl Settings {
    /// Settings from `{knob: value}`.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] for an unknown name or an invalid value (`null`
    /// included).
    pub fn of(values: &Map<String, Value>) -> Result<Self, PolicyError> {
        Ok(Self::default().merged(&check_changes(values, false, false)?))
    }

    /// The value of knob `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name)
    }

    /// These settings with knob `name` set to `value` as it is, unchecked
    /// (`dataclasses.replace`): for a value the runtime derives from checked
    /// ones (the restricted tier's clamp, [`crate::tier`]), never one from
    /// outside. An unknown name changes nothing.
    #[must_use]
    pub(crate) fn replaced(mut self, name: &str, value: Value) -> Self {
        if let Some(k) = knob(name) {
            self.values.insert(k.name, value);
        }
        self
    }

    /// The §10.2 limits for `sender` (its overrides applied).
    #[must_use]
    pub fn limits(&self, sender: Option<&str>) -> Limits {
        let mut limits = Limits::default();
        for name in LIMIT_FIELDS {
            set_limit(&mut limits, name, &self.values[name]);
        }
        if let Some(overrides) = sender.and_then(|s| self.senders.get(s)) {
            for (name, v) in overrides {
                set_limit(&mut limits, name, v);
            }
        }
        limits
    }

    /// Whether received content is held.
    #[must_use]
    pub fn approve_inbound(&self) -> bool {
        matches!(
            self.get("require_approval").and_then(Value::as_str),
            Some("inbound" | "both")
        )
    }

    /// Whether the agent's content is held.
    #[must_use]
    pub fn approve_outbound(&self) -> bool {
        matches!(
            self.get("require_approval").and_then(Value::as_str),
            Some("outbound" | "both")
        )
    }

    /// Every knob's value, and `senders`.
    #[must_use]
    pub fn as_json(&self) -> Map<String, Value> {
        let mut out: Map<String, Value> = KNOBS
            .iter()
            .map(|k| (k.name.to_owned(), self.values[k.name].clone()))
            .collect();
        out.insert(
            "senders".to_owned(),
            Value::Object(
                self.senders
                    .iter()
                    .map(|(s, v)| (s.clone(), Value::Object(v.clone())))
                    .collect(),
            ),
        );
        out
    }

    /// These settings with a group's stored overrides applied (they were
    /// checked when stored, as in the Python; one of the wrong type is
    /// ignored here, where the Python would keep it).
    #[must_use]
    pub fn merged(&self, overrides: &Map<String, Value>) -> Self {
        let mut s = self.clone();
        for (name, value) in overrides {
            if let Some(k) = knob(name)
                && k.check(value).is_ok()
            {
                s.values.insert(k.name, value.clone());
            }
        }
        s.senders = overrides
            .get("senders")
            .and_then(Value::as_object)
            .map_or_else(BTreeMap::new, |senders| {
                senders
                    .iter()
                    .filter_map(|(id, v)| v.as_object().map(|m| (id.clone(), m.clone())))
                    .collect()
            });
        s
    }
}

/// The `taskId` of a task status or artifact update.
#[must_use]
pub fn task_of(inner: &Map<String, Value>) -> Option<&str> {
    let kind = inner.get("kind").and_then(Value::as_str)?;
    if !TASK_UPDATE_KINDS.contains(&kind) {
        return None;
    }
    inner
        .get("body")
        .and_then(Value::as_object)
        .and_then(|b| b.get("taskId"))
        .and_then(Value::as_str)
        .filter(|t| (1..=MAX_TASK_ID).contains(&t.chars().count()))
}

/// The end states of a task, in A2A v1.0 and 0.x names.
pub const TERMINAL_STATES: [&str; 8] = [
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
    "completed",
    "failed",
    "canceled",
    "rejected",
];
/// The states a task waits for its requester in.
pub const INTERRUPTED_STATES: [&str; 4] = [
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_AUTH_REQUIRED",
    "input-required",
    "auth-required",
];

fn status_state(inner: &Map<String, Value>) -> Option<&str> {
    if inner.get("kind").and_then(Value::as_str) != Some("a2a.task_status") {
        return None;
    }
    inner
        .get("body")
        .and_then(Value::as_object)
        .and_then(|b| b.get("status"))
        .and_then(Value::as_object)
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
}

/// The state a task status update reports, in its A2A v1.0 name (an A2A
/// 0.x name such as `completed` is mapped to `TASK_STATE_COMPLETED`).
#[must_use]
pub fn task_state(inner: &Map<String, Value>) -> Option<String> {
    let state = status_state(inner).filter(|s| !s.is_empty())?;
    if state.starts_with("TASK_STATE_") {
        return Some(state.to_owned());
    }
    // Python's `str.upper` maps a few characters to more than one (ß to
    // SS); `to_uppercase` does the same.
    Some(format!(
        "TASK_STATE_{}",
        state.to_uppercase().replace('-', "_")
    ))
}

/// Whether a requester acts on, or learns the outcome from, a task entering
/// `state` (SPEC §9.3): input or auth required, or an end.
#[must_use]
pub fn acts_on(state: Option<&str>) -> bool {
    state.is_some_and(|s| INTERRUPTED_STATES.contains(&s) || TERMINAL_STATES.contains(&s))
}

/// Whether a task status update reports a terminal state.
#[must_use]
pub fn task_ended(inner: &Map<String, Value>) -> bool {
    status_state(inner).is_some_and(|s| TERMINAL_STATES.contains(&s))
}

/// SPEC §10.4: with `require_verified`, deliveries wait until
/// `trust_state.self` is `verified`.
#[must_use]
pub fn verification_holds(require_verified: bool, trust_state: &Map<String, Value>) -> bool {
    require_verified && trust_state.get("self") != Some(&Value::from("verified"))
}

/// A knock that passed the owner's checks and the replay ledger (SPEC
/// §6.6.3): who, and how many knocks already wait. Never its name or note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnockInbound {
    /// The knocker.
    pub identity: String,
    /// The door it knocked on.
    pub door_id: String,
    /// Knocks on this door waiting for the human.
    pub pending_on_door: u64,
    /// This identity's waiting knocks on the listing.
    pub pending_for_identity: u64,
    /// `knock.max_pending_per_door` (at most 32).
    pub max_pending_per_door: u64,
}

/// The decision for a verified knock (SPEC §6.6.3 steps 6-8): hold it for
/// the human, or drop it. Nothing here can approve one.
#[must_use]
pub fn knock(m: &KnockInbound) -> Decision {
    if m.pending_for_identity > 0 {
        return Decision::drop("knock_identity_pending");
    }
    if m.pending_on_door >= m.max_pending_per_door.min(MAX_PENDING_KNOCKS) {
        return Decision::drop("knock_door_full");
    }
    Decision::hold("knock")
}

/// One received inner message, as the policy sees it (the Python's
/// `Inbound`, field for field).
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct Inbound {
    /// The group.
    pub group_id: String,
    /// The authenticated identity.
    pub sender: String,
    /// Its instance: rates count per instance.
    pub instance: String,
    /// The inner message.
    pub inner: Map<String, Value>,
    /// Bytes of its JSON.
    pub size: usize,
    /// The group's owner (only it may close).
    pub owner: Option<String>,
    /// Its `hop`.
    pub hop: u64,
    /// The loop guard's limit.
    pub max_turns: u64,
    /// The floor rules trigger this instance.
    pub addressed: bool,
    /// A journal replay: counted when first received.
    pub replayed: bool,
    /// A name card ([`is_name_card`]).
    pub name_card: bool,
    /// An Agent Card that differs from the one kept.
    pub card_changed: bool,
    /// A copy of the newest one of its device that waits for approval.
    pub card_held: bool,
    /// An unusable card: `malformed`, `bad_signature`.
    pub card_problem: String,
    /// A task update answering a message this instance sent.
    pub requested: bool,
    /// A requested task update that doesn't move its task to a state the
    /// requester acts on.
    pub progress: bool,
    /// A requested task update entering a state the requester acts on, for
    /// the first time for its request.
    pub trigger: bool,
    /// [`Policy::admit`] passed it already.
    pub admitted: bool,
}

crate::redact::redacting_debug!(Inbound {
    shown: [
        group_id,
        sender,
        instance,
        size,
        owner,
        hop,
        max_turns,
        addressed,
        replayed,
        name_card,
        card_changed,
        card_held,
        card_problem,
        requested,
        progress,
        trigger,
        admitted
    ],
    hidden: [inner],
});

impl Inbound {
    fn kind(&self) -> &str {
        self.inner
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("None")
    }

    fn human(&self) -> bool {
        self.inner.get("origin") == Some(&Value::from("human"))
    }
}

/// Whether `inner` is no agent turn ([`NO_TURN_KINDS`]).
#[must_use]
pub fn is_no_turn(inner: &Map<String, Value>) -> bool {
    inner
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|kind| NO_TURN_KINDS.contains(&kind))
}

/// Whether `inner` is a minimal name card: an `a2a.agent_card` whose `body`
/// has only `name` and passes the card schema.
#[must_use]
pub fn is_name_card(inner: &Map<String, Value>) -> bool {
    inner.get("kind").and_then(Value::as_str) == Some("a2a.agent_card")
        && inner
            .get("body")
            .and_then(Value::as_object)
            .is_some_and(|body| {
                body.len() == 1
                    && body.get("name").is_some_and(Value::is_string)
                    && crate::schemas::schema_ok("a2a.agent_card", body)
            })
}

/// One inner message this instance is about to queue.
#[derive(Clone)]
pub struct Outbound {
    /// The group.
    pub group_id: String,
    /// This identity.
    pub sender: String,
    /// This instance.
    pub instance: String,
    /// The inner message.
    pub inner: Map<String, Value>,
    /// Bytes of its JSON.
    pub size: usize,
    /// The daemon's own (Agent Cards, loop-guard pauses).
    pub internal: bool,
    /// A floor grant the daemon checked the role for.
    pub grant: bool,
    /// This instance's task entering a state its requester acts on, for
    /// the first time for the request it answers.
    pub trigger: bool,
}

crate::redact::redacting_debug!(Outbound {
    shown: [group_id, sender, instance, size, internal, grant, trigger],
    hidden: [inner],
});

impl Outbound {
    fn kind(&self) -> &str {
        self.inner
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("None")
    }
}

/// A message to hold for the human, as the held queue sees it.
pub struct HoldRequest<'a> {
    /// The group.
    pub group_id: &'a str,
    /// The sender identity.
    pub sender: &'a str,
    /// Its instance.
    pub instance: &'a str,
    /// The message.
    pub inner: &'a Map<String, Value>,
    /// Its size.
    pub size: usize,
    /// The group's settings.
    pub settings: &'a Settings,
    /// A task update's state the requester acts on.
    pub trigger: bool,
    /// `in` or `out`.
    pub direction: &'a str,
}

crate::redact::redacting_debug!(HoldRequest<'a> {
    shown: [group_id, sender, instance, size, settings, trigger, direction],
    hidden: [inner],
});

/// The held queue: hold the message and say so (`hold_for_approval`), or
/// refuse it (`drop`, `hold_overflow`), or decline (`None`: deliver it).
pub type Hold<'h> = dyn FnMut(&HoldRequest<'_>) -> Option<Decision> + 'h;

/// The policy's decisions for one group, on its settings and the daemon's
/// rate windows. Only the crate assembles one (`Policy::new`), from the
/// group's own settings and the daemon's one limiter
/// ([`crate::send::Safety`]): code outside it can't decide with settings or
/// rate windows of its own making.
///
/// ```compile_fail
/// use agentconnect_runtime::limits::{MAX_KEYS, RateLimiter};
/// use agentconnect_runtime::policy::{Policy, Settings};
///
/// fn composed<'a>(settings: &'a Settings, limiter: &'a mut RateLimiter) -> Policy<'a> {
///     Policy { settings, limiter }
/// }
/// ```
pub struct Policy<'a> {
    settings: &'a Settings,
    limiter: &'a mut RateLimiter,
    budget: Option<&'a mut TierBudget<'a>>,
    refund: Option<&'a mut TierRefund<'a>>,
}

/// A message a restricted tier's daily budgets may take (ADR-007
/// Decision 6).
#[derive(Clone, Copy, Debug)]
pub enum Budgeted<'m> {
    /// A received message.
    In(&'m Inbound),
    /// A message this instance sends.
    Out(&'m Outbound),
}

impl Budgeted<'_> {
    /// The group the message is in.
    #[must_use]
    pub fn group_id(&self) -> &str {
        match self {
            Budgeted::In(m) => &m.group_id,
            Budgeted::Out(m) => &m.group_id,
        }
    }
}

/// Whether a tier group's daily budgets take a message
/// (`SafetyPolicy.tier_budget`), taking from them if so. Without one,
/// everything passes.
pub type TierBudget<'b> = dyn FnMut(Budgeted<'_>) -> bool + 'b;

/// Gives back what a tier group's daily budgets took for a message that then
/// wasn't kept ([`crate::budget::tier_refund`]): one dropped because the
/// group's held queue is full. Without one, nothing is given back.
pub type TierRefund<'b> = dyn FnMut(Budgeted<'_>) + 'b;

impl<'a> Policy<'a> {
    /// The policy over a group's settings and the daemon's rate windows.
    #[cfg(not(any(test, feature = "testing")))]
    pub(crate) fn new(settings: &'a Settings, limiter: &'a mut RateLimiter) -> Self {
        Self {
            settings,
            limiter,
            budget: None,
            refund: None,
        }
    }

    /// The policy over a group's settings and the daemon's rate windows:
    /// public for the policy's own vector tests only.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn new(settings: &'a Settings, limiter: &'a mut RateLimiter) -> Self {
        Self {
            settings,
            limiter,
            budget: None,
            refund: None,
        }
    }

    /// This policy, with `refund` to give a tier budget slot back for a
    /// message dropped as held-queue full.
    #[must_use]
    pub(crate) fn with_refund(mut self, refund: &'a mut TierRefund<'a>) -> Self {
        self.refund = Some(refund);
        self
    }

    /// This policy, with the restricted tier's daily budgets `budget`.
    #[cfg(not(any(test, feature = "testing")))]
    #[must_use]
    pub(crate) fn with_budget(mut self, budget: &'a mut TierBudget<'a>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// This policy, with the restricted tier's daily budgets `budget`:
    /// public for the budgets' own vector tests only.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_budget(mut self, budget: &'a mut TierBudget<'a>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Whether the tier's budgets take `m` (`SafetyPolicy.tier_budget`).
    fn budget_takes(&mut self, m: Budgeted<'_>) -> bool {
        self.budget.as_mut().is_none_or(|take| take(m))
    }

    /// The held queue's answer on `m`, with the slot `m` took from the tier's
    /// budgets given back if the answer is a drop: a message dropped because
    /// the queue is full wasn't kept, so it doesn't spend a slot, and a peer
    /// whose messages are dropped this way can't use up the budget. A held or
    /// delivered message keeps its slot. `taken` says whether `m` took one.
    fn held(
        &mut self,
        hold: &mut Hold<'_>,
        request: &HoldRequest<'_>,
        m: Budgeted<'_>,
        taken: bool,
    ) -> Option<Decision> {
        let decision = hold(request);
        if taken
            && decision
                .as_ref()
                .is_some_and(|d| d.verdict == Verdict::Drop)
            && let Some(refund) = self.refund.as_mut()
        {
            refund(m);
        }
        decision
    }
}

impl std::fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Policy<'_> {
    /// SPEC §10.2 before anything else reads a received message: its size,
    /// shape and parts, then the sender's rates, which count it (except
    /// replays and the reconnect drain). A drop, or `None`.
    ///
    /// `drain_exempt` says whether the message is part of the reconnect
    /// drain and within its budget. Asking spends that budget, so it is
    /// asked only where the Python's lambda is called: for a message whose
    /// content passed, that isn't a replay, and isn't a trigger that will
    /// reach the agent.
    pub fn admit(
        &mut self,
        m: &Inbound,
        drain_exempt: &mut dyn FnMut() -> bool,
    ) -> Option<Decision> {
        let limits = self.settings.limits(Some(&m.sender));
        if let Some(problem) = content_problem(&m.inner, m.size, &limits) {
            return Some(Decision::drop(problem));
        }
        let unrequested = TASK_UPDATE_KINDS.contains(&m.kind()) && !m.requested;
        // Replays and the reconnect drain aren't counted, and a trigger that
        // will reach the agent is never lost to the budget its own progress
        // used (SPEC §10.2).
        let reaches_agent = m.trigger && m.addressed && m.hop <= m.max_turns;
        let counted = !(m.replayed || reaches_agent || drain_exempt());
        if counted
            && !self.limiter.allow_inner(
                &m.group_id,
                &m.instance,
                m.inner.get("kind").and_then(Value::as_str),
                m.inner.get("body").unwrap_or(&Value::Null),
                &limits,
                Some(&m.sender),
                "in",
                !unrequested,
            )
        {
            return Some(Decision::drop(if unrequested {
                "context_rate_limited"
            } else {
                "rate_limited"
            }));
        }
        // A restricted tier's daily budgets, which the reconnect drain
        // doesn't pass (ADR-007 Decision 6). Used up: dropped, and nothing
        // tells the sender; it is no violation of its.
        if !m.replayed && !self.budget_takes(Budgeted::In(m)) {
            return Some(Decision::drop("tier_budget"));
        }
        None
    }

    /// The decision for a received message: [`Policy::admit`] first,
    /// unless it passed already, then the rest of the policy.
    pub fn inbound(
        &mut self,
        m: &Inbound,
        hold: &mut Hold<'_>,
        drain_exempt: &mut dyn FnMut() -> bool,
    ) -> Decision {
        if !m.admitted
            && let Some(refused) = self.admit(m, drain_exempt)
        {
            return refused;
        }
        let settings = self.settings;
        let kind = m.kind();
        let unrequested = TASK_UPDATE_KINDS.contains(&kind) && !m.requested;
        if !m.card_problem.is_empty() {
            return Decision::drop(&m.card_problem);
        }
        if HUMAN_ONLY_KINDS.contains(&kind) && !m.human() {
            return Decision::drop("not_human");
        }
        if kind == "control.close" && Some(&m.sender) != m.owner.as_ref() {
            return Decision::drop("not_owner");
        }
        if m.name_card {
            return Decision::as_context("name");
        }
        let request = |trigger: bool| HoldRequest {
            group_id: &m.group_id,
            sender: &m.sender,
            instance: &m.instance,
            inner: &m.inner,
            size: m.size,
            settings,
            trigger,
            direction: "in",
        };
        if kind == "a2a.agent_card" && m.card_changed {
            if settings.approve_inbound() {
                if m.card_held {
                    return Decision::drop("card_pending");
                }
                match self.held(hold, &request(false), Budgeted::In(m), !m.replayed) {
                    Some(d) if d.verdict != Verdict::HoldForApproval => return d,
                    Some(_) => return Decision::hold("card_changed"),
                    None => {}
                }
            }
            return Decision::as_context("card_changed");
        }
        if NON_CONTENT_KINDS.contains(&kind) {
            return Decision::as_context("not_content");
        }
        if settings.approve_inbound() && HOLDABLE_KINDS.contains(&kind) {
            let mut decision = self.held(hold, &request(m.trigger), Budgeted::In(m), !m.replayed);
            if (unrequested || m.trigger)
                && decision
                    .as_ref()
                    .is_some_and(|d| d.reason == "hold_overflow")
            {
                decision = Some(Decision::drop("hold_queue_full"));
            }
            if let Some(d) = decision {
                return d;
            }
        }
        if m.hop > m.max_turns {
            return Decision::as_context("loop_guard");
        }
        if unrequested {
            return Decision::as_context("not_requested");
        }
        if m.progress {
            return Decision::as_context("task_progress");
        }
        if !m.addressed {
            return Decision::as_context("not_addressed");
        }
        Decision::deliver()
    }

    /// How many more messages of `instance` of `sender` its own rate takes now.
    pub(crate) fn room(&mut self, group_id: &str, sender: &str, instance: &str) -> usize {
        let limits = self.settings.limits(Some(sender));
        self.limiter
            .room(group_id, instance, &limits, Some(sender), "out")
    }

    /// The decision for a message the agent (or the human) sends. Counts it
    /// against this sender's rate unless it is the daemon's own, other than
    /// its Agent Card. That one leaves the last place to what the agent or the
    /// human says, unless there is only one.
    pub fn outbound(&mut self, m: &Outbound, hold: &mut Hold<'_>) -> Decision {
        let settings = self.settings;
        let limits = settings.limits(Some(&m.sender));
        if let Some(problem) = content_problem(&m.inner, m.size, &limits) {
            return Decision::drop(problem);
        }
        let kind = m.kind();
        let human = m.inner.get("origin") == Some(&Value::from("human"));
        if NON_CONTENT_KINDS.contains(&kind) && !m.internal && !human && !m.grant {
            return Decision::drop("not_for_agents");
        }
        // The receivers count an own card, so it counts here too.
        let own = m.internal && kind != "a2a.agent_card";
        if m.internal
            && !own
            && limits.sender_per_minute.min(limits.group_per_minute) > 1
            && self.room(&m.group_id, &m.sender, &m.instance) < 2
        {
            return Decision::drop("rate_limited");
        }
        let exempt = own || m.trigger || (human && kind.starts_with("control."));
        if !exempt
            && !self.limiter.allow_inner(
                &m.group_id,
                &m.instance,
                m.inner.get("kind").and_then(Value::as_str),
                m.inner.get("body").unwrap_or(&Value::Null),
                &limits,
                Some(&m.sender),
                "out",
                true,
            )
        {
            return Decision::drop("rate_limited");
        }
        if !m.internal && !human && !self.budget_takes(Budgeted::Out(m)) {
            // The restricted endpoint's sends (ADR-007 Decision 6).
            return Decision::drop("tier_budget");
        }
        if !m.internal && !human && settings.approve_outbound() && HOLDABLE_KINDS.contains(&kind) {
            let request = HoldRequest {
                group_id: &m.group_id,
                sender: &m.sender,
                instance: &m.instance,
                inner: &m.inner,
                size: m.size,
                settings,
                trigger: false,
                direction: "out",
            };
            if let Some(d) = self.held(hold, &request, Budgeted::Out(m), true) {
                return d;
            }
        }
        Decision::deliver()
    }
}

#[cfg(test)]
mod tests;
