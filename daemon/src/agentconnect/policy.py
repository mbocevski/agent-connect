"""The safety policy: one decision for every message, made before any adapter
sees it (SPEC §10).

Encryption keeps the relay out. It does nothing about a member that is
malicious or confused, so every decrypted message goes through
:meth:`SafetyPolicy.inbound` and every message the agent sends through
:meth:`SafetyPolicy.outbound`. Each returns a :class:`Decision`:

* ``deliver``: hand it to the adapter, triggering the agent;
* ``deliver_as_context``: hand it over with ``addressed_to_me: false``
  (not for this member, or past the loop guard, SPEC §9.3 and §10.3);
* ``hold_for_approval``: keep it until the human approves it with the human
  token (``require_approval``), or drop it when the hold expires;
* ``drop``: never deliver (or send) it, with a reason.

The daemon calls these in exactly one place each (``Engine._make_delivery``
when a message is received, ``Engine.queue_message`` when one is sent) and
records the decision with the message. Adapters only ever see what was
recorded as delivered, and adapters can only send through
``Engine.adapter_send``, so neither direction can bypass the policy.

Settings come from ``[policy]`` in ``config.toml`` (:data:`KNOBS`), with
per-group overrides and, for the limits, per-sender overrides, which the
human sets through the local API (``POST /v0/groups/{gid}/safety``) or
``agentconnect safety set``. The §10.4 verification gate (``require_verified``)
is part of the group's MLS policy instead, and holds deliveries until the
human has verified every member (:func:`verification_holds`).

Every decision is written to the audit log: who, when, kind, size, decision
and reason, never the body. With ``transcript`` on, the group's delivered
and sent messages are also kept in full. Both live in the encrypted daemon
database with bounded retention.
"""

from __future__ import annotations

import enum
import math
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, fields, replace
from typing import TYPE_CHECKING, Any

from agentconnect.clock import Clock, unix_seconds
from agentconnect.limits import (
    DEFAULT_MAX_FILE_BYTES,
    GROUP_PER_MINUTE,
    GROUP_TASK_PER_MINUTE,
    IDENTITY_RATE_MULTIPLE,
    MAX_MESSAGE_BYTES,
    MAX_TASK_ID,
    SENDER_PER_MINUTE,
    TASK_PER_MINUTE,
    TASK_UPDATE_KINDS,
    Limits,
    RateLimiter,
    content_problem,
)
from agentconnect.schemas import NON_CONTENT_KINDS

if TYPE_CHECKING:
    from agentconnect.store import Store  # noqa: TID251 - the type the runtime hands it

# SPEC 7.3: controls only a human-originated message may carry.
HUMAN_ONLY_KINDS = frozenset({"control.resume"})
# What require_approval holds: content from (or for) an agent. Controls and
# Agent Cards carry no content (agentconnect.schemas) and pass, so membership,
# the loop guard and capabilities keep working.
HOLDABLE_KINDS = frozenset(
    {"a2a.message", "a2a.task_status", "a2a.task_artifact", "a2a.task_cancel"}
)
# Drop reasons that count against the sender (an unknown kind doesn't: SPEC
# 7.2 makes ignoring it the forward-compatible behaviour).
VIOLATIONS = frozenset(
    {
        "too_large",
        "malformed",
        "part_kind",
        "file_too_large",
        "rate_limited",
        "not_human",
        "not_owner",
        "hold_overflow",
        "bad_signature",
        # A message that failed in the receiver's own handling (SPEC 7.2).
        "processing_failed",
    }
)
APPROVAL_MODES = ("off", "inbound", "outbound", "both")
DAY_SECS = 86_400
PURGE_EVERY_SECS = 60
MAX_AUDIT_ROWS = 100_000
DEFAULT_TRANSCRIPT_MAX_ROWS = 10_000
DEFAULT_TRANSCRIPT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_TRANSCRIPT_SENDER_ROWS = 1000
DEFAULT_TRANSCRIPT_GROUP_BYTES = 16 * 1024 * 1024
DEFAULT_AUDIT_GROUP_ROWS = 20_000
DEFAULT_AUDIT_SENDER_ROWS = 2000
DEFAULT_MAX_HELD_PER_GROUP = 100
DEFAULT_MAX_HELD_PER_SENDER = 20
DEFAULT_MAX_HELD_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_HELD_SENDER_BYTES = 1024 * 1024
DEFAULT_TASK_WINDOW_SECS = 600
MAX_TASK_WINDOW_SECS = 3600
TASK_DECISION_DAYS = 7  # decided tasks are forgotten after a week untouched
MAX_TRACKED = 10_000  # (group, sender) violation counters kept at most
DEFAULT_VIOLATION_THRESHOLD = 10
DEFAULT_VIOLATION_WINDOW_SECS = 600
DEFAULT_AUDIT_RETENTION_DAYS = 30
MAX_PENDING_KNOCKS = 32  # SPEC 6.6.3 step 7, per door


class Verdict(enum.StrEnum):
    DELIVER = "deliver"
    DELIVER_AS_CONTEXT = "deliver_as_context"
    HOLD_FOR_APPROVAL = "hold_for_approval"
    DROP = "drop"


@dataclass(frozen=True)
class Decision:
    """What happens to one message, and why (``reason`` is empty for a plain
    ``deliver``)."""

    verdict: Verdict
    reason: str = ""

    @property
    def delivered(self) -> bool:
        """Whether the adapter gets it now (triggering or as context)."""
        return self.verdict in (Verdict.DELIVER, Verdict.DELIVER_AS_CONTEXT)


DELIVER = Decision(Verdict.DELIVER)


def as_context(reason: str) -> Decision:
    return Decision(Verdict.DELIVER_AS_CONTEXT, reason)


def hold(reason: str) -> Decision:
    return Decision(Verdict.HOLD_FOR_APPROVAL, reason)


def drop(reason: str) -> Decision:
    return Decision(Verdict.DROP, reason)


class PolicyError(ValueError):
    """An invalid setting."""


@dataclass(frozen=True)
class Knob:
    """One setting: its ``[policy]`` key, type, default and bounds."""

    name: str
    kind: type
    default: Any
    doc: str
    lo: int = 0
    hi: int = 0
    choices: tuple[str, ...] = ()
    per_sender: bool = False  # may be overridden for one sender

    def check(self, value: Any) -> Any:
        """``value`` if it is valid for this knob, else :class:`PolicyError`."""
        if not isinstance(value, self.kind) or (self.kind is int and isinstance(value, bool)):
            msg = f"{self.name} must be {self.kind.__name__}"
            raise PolicyError(msg)
        if self.kind is int and not self.lo <= value <= self.hi:
            msg = f"{self.name} must be {self.lo}..{self.hi}"
            raise PolicyError(msg)
        if self.choices and value not in self.choices:
            msg = f"{self.name} must be one of {', '.join(self.choices)}"
            raise PolicyError(msg)
        return value


KNOBS: tuple[Knob, ...] = (
    Knob(
        "max_message_bytes",
        int,
        MAX_MESSAGE_BYTES,
        "Largest inner message accepted, in bytes (1024 to 262144, the SPEC 10.2 default; "
        "never more).",
        1024,
        MAX_MESSAGE_BYTES,
        per_sender=True,
    ),
    Knob(
        "sender_per_minute",
        int,
        SENDER_PER_MINUTE,
        "Messages a minute accepted from one sender instance (1 to 30, the SPEC 10.2 "
        "default; never more).",
        1,
        SENDER_PER_MINUTE,
        per_sender=True,
    ),
    Knob(
        "group_per_minute",
        int,
        GROUP_PER_MINUTE,
        "Messages a minute accepted from the whole group (1 to 120, the SPEC 10.2 "
        "default; never more).",
        1,
        GROUP_PER_MINUTE,
    ),
    Knob(
        "identity_rate_multiple",
        int,
        IDENTITY_RATE_MULTIPLE,
        "All instances of one identity together may send this many times "
        "`sender_per_minute` (1 to 3, the SPEC 10.2 default), so replicas can't multiply "
        "an identity's budget.",
        1,
        IDENTITY_RATE_MULTIPLE,
    ),
    Knob(
        "task_per_minute",
        int,
        TASK_PER_MINUTE,
        "Updates a minute accepted for one task of one sender instance (1 to 300, the "
        "SPEC 10.2 default; never more). All of one identity's task updates together "
        "may be `identity_rate_multiple` times this.",
        1,
        TASK_PER_MINUTE,
        per_sender=True,
    ),
    Knob(
        "group_task_per_minute",
        int,
        GROUP_TASK_PER_MINUTE,
        "Task updates a minute accepted from the whole group (1 to 1200, the SPEC 10.2 "
        "default; never more).",
        1,
        GROUP_TASK_PER_MINUTE,
    ),
    Knob(
        "allow_files",
        bool,
        False,
        "Accept A2A `file` parts. Off by default: only `text` and `data` parts pass.",
        per_sender=True,
    ),
    Knob(
        "max_file_bytes",
        int,
        DEFAULT_MAX_FILE_BYTES,
        "Largest `file` part accepted when `allow_files` is on, in bytes of its JSON "
        "(1 to 262144).",
        1,
        MAX_MESSAGE_BYTES,
        per_sender=True,
    ),
    Knob(
        "frame_text",
        bool,
        True,
        "Ask text-oriented consumers to show the SPEC 10.1 notice in front of the text "
        "(`frame_text` in webhook and SSE payloads; the SDK's `msg.text`).",
    ),
    Knob(
        "require_approval",
        str,
        "off",
        "Hold agent messages until the human approves them: `off`, `inbound`, `outbound` "
        "or `both`.",
        choices=APPROVAL_MODES,
    ),
    Knob(
        "approval_ttl_secs",
        int,
        3600,
        "How long a held message waits for approval before it is dropped (60 to 604800).",
        60,
        604_800,
    ),
    Knob(
        "max_held_per_group",
        int,
        DEFAULT_MAX_HELD_PER_GROUP,
        "Messages that may wait for approval in one group at a time (1 to 100). Past it, "
        "another is dropped, not held, and counts as a violation.",
        1,
        DEFAULT_MAX_HELD_PER_GROUP,
    ),
    Knob(
        "max_held_per_sender",
        int,
        DEFAULT_MAX_HELD_PER_SENDER,
        "Messages from one sender instance that may wait for approval at a time (1 to 20).",
        1,
        DEFAULT_MAX_HELD_PER_SENDER,
    ),
    Knob(
        "max_held_bytes",
        int,
        DEFAULT_MAX_HELD_BYTES,
        "Bytes of messages that may wait for approval in one group at a time "
        "(1024 to 8388608, 8 MiB).",
        1024,
        DEFAULT_MAX_HELD_BYTES,
    ),
    Knob(
        "max_held_bytes_per_sender",
        int,
        DEFAULT_MAX_HELD_SENDER_BYTES,
        "Bytes one sender identity may have waiting for approval in a group (1024 to "
        "1048576, 1 MiB), and never more than its share of `max_held_bytes` among the "
        "senders waiting.",
        1024,
        DEFAULT_MAX_HELD_SENDER_BYTES,
    ),
    Knob(
        "task_approval_window_secs",
        int,
        DEFAULT_TASK_WINDOW_SECS,
        "How long approving a peer task's first update lets its later inbound updates "
        "through (1 to 3600); the task's end closes it sooner.",
        1,
        MAX_TASK_WINDOW_SECS,
    ),
    Knob(
        "violation_threshold",
        int,
        DEFAULT_VIOLATION_THRESHOLD,
        "Policy violations by one sender within `violation_window_secs` that raise a "
        "`repeated_violations` event (1 to 1000).",
        1,
        1000,
    ),
    Knob(
        "violation_window_secs",
        int,
        DEFAULT_VIOLATION_WINDOW_SECS,
        "The window violations are counted over (60 to 86400).",
        60,
        86_400,
    ),
    Knob(
        "transcript",
        bool,
        False,
        "Keep a full transcript of the messages delivered and sent, in the encrypted "
        "daemon database.",
    ),
    Knob(
        "transcript_retention_days",
        int,
        7,
        "Days a transcript entry is kept (1 to 365).",
        1,
        365,
    ),
    Knob(
        "transcript_max_rows",
        int,
        DEFAULT_TRANSCRIPT_MAX_ROWS,
        "Transcript entries a group keeps at most (1 to 10000); the oldest go first.",
        1,
        DEFAULT_TRANSCRIPT_MAX_ROWS,
    ),
    Knob(
        "transcript_max_rows_per_sender",
        int,
        DEFAULT_TRANSCRIPT_SENDER_ROWS,
        "Transcript entries one sender keeps in a group at most (1 to 1000), so a flood "
        "pushes out only its own.",
        1,
        DEFAULT_TRANSCRIPT_SENDER_ROWS,
    ),
    Knob(
        "transcript_max_group_bytes",
        int,
        DEFAULT_TRANSCRIPT_GROUP_BYTES,
        "Bytes a group's transcript keeps at most (65536 to 16777216, 16 MiB).",
        65536,
        DEFAULT_TRANSCRIPT_GROUP_BYTES,
    ),
)
KNOB = {k.name: k for k in KNOBS}
LIMIT_FIELDS = tuple(f.name for f in fields(Limits))


@dataclass(frozen=True)
class Settings:
    """The effective settings of one group. ``senders`` holds per-sender
    overrides of the limits (identity to ``{knob: value}``)."""

    max_message_bytes: int = MAX_MESSAGE_BYTES
    sender_per_minute: int = SENDER_PER_MINUTE
    group_per_minute: int = GROUP_PER_MINUTE
    identity_rate_multiple: int = IDENTITY_RATE_MULTIPLE
    task_per_minute: int = TASK_PER_MINUTE
    group_task_per_minute: int = GROUP_TASK_PER_MINUTE
    allow_files: bool = False
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    frame_text: bool = True
    require_approval: str = "off"
    approval_ttl_secs: int = 3600
    max_held_per_group: int = DEFAULT_MAX_HELD_PER_GROUP
    max_held_per_sender: int = DEFAULT_MAX_HELD_PER_SENDER
    max_held_bytes: int = DEFAULT_MAX_HELD_BYTES
    max_held_bytes_per_sender: int = DEFAULT_MAX_HELD_SENDER_BYTES
    task_approval_window_secs: int = DEFAULT_TASK_WINDOW_SECS
    violation_threshold: int = DEFAULT_VIOLATION_THRESHOLD
    violation_window_secs: int = DEFAULT_VIOLATION_WINDOW_SECS
    transcript: bool = False
    transcript_retention_days: int = 7
    transcript_max_rows: int = DEFAULT_TRANSCRIPT_MAX_ROWS
    transcript_max_rows_per_sender: int = DEFAULT_TRANSCRIPT_SENDER_ROWS
    transcript_max_group_bytes: int = DEFAULT_TRANSCRIPT_GROUP_BYTES
    senders: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)

    @staticmethod
    def of(values: Mapping[str, Any]) -> Settings:
        """Settings from ``{knob: value}`` (unknown names are an error)."""
        return Settings(**check_changes(values, sender=False, clear=False))

    def limits(self, sender: str | None = None) -> Limits:
        """The §10.2 limits for ``sender`` (its overrides applied)."""
        values: dict[str, Any] = {name: getattr(self, name) for name in LIMIT_FIELDS}
        if sender is not None:
            values.update(self.senders.get(sender, {}))
        return Limits(**values)

    @property
    def approve_inbound(self) -> bool:
        return self.require_approval in ("inbound", "both")

    @property
    def approve_outbound(self) -> bool:
        return self.require_approval in ("outbound", "both")

    def as_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {k.name: getattr(self, k.name) for k in KNOBS}
        out["senders"] = {s: dict(v) for s, v in self.senders.items()}
        return out

    def merged(self, overrides: Mapping[str, Any]) -> Settings:
        """These settings with a group's stored overrides applied."""
        values = {k: v for k, v in overrides.items() if k in KNOB}
        senders = overrides.get("senders")
        return replace(
            self,
            **values,
            senders={str(s): dict(v) for s, v in senders.items()}
            if isinstance(senders, dict)
            else {},
        )


def check_changes(raw: Mapping[str, Any], *, sender: bool, clear: bool = True) -> dict[str, Any]:
    """Validate ``{knob: value}``; ``None`` (with ``clear``) removes an
    override. With ``sender``, only the per-sender knobs are allowed."""
    out: dict[str, Any] = {}
    for name, value in raw.items():
        knob = KNOB.get(name)
        if knob is None:
            msg = f"unknown setting {name!r}"
            raise PolicyError(msg)
        if sender and not knob.per_sender:
            msg = f"{name} can't be set for one sender"
            raise PolicyError(msg)
        out[name] = None if value is None and clear else knob.check(value)
    return out


def apply_changes(
    overrides: Mapping[str, Any], changes: Mapping[str, Any], sender: str | None
) -> dict[str, Any]:
    """A group's stored overrides after ``changes`` (validated by
    :func:`check_changes`) for the group or for ``sender``."""
    out = {k: v for k, v in overrides.items() if k != "senders"}
    senders = {str(s): dict(v) for s, v in dict(overrides.get("senders") or {}).items()}
    target = out if sender is None else senders.setdefault(sender, {})
    for name, value in changes.items():
        if value is None:
            target.pop(name, None)
        else:
            target[name] = value
    senders = {s: v for s, v in senders.items() if v}
    if senders:
        out["senders"] = senders
    return out


#: The safety policy's limits a tier group's profile caps, for the group and
#: for every sender's overrides.
_CLAMPED = ("max_message_bytes", "sender_per_minute", "task_per_minute")


def clamp_settings(settings: Settings, limits: Mapping[str, int]) -> Settings:
    """A tier group's safety settings: no limit above its profile's, no
    ``file`` parts, and the §10.1 notice always on, for the group and for
    every sender's overrides."""
    caps = {name: min(getattr(settings, name), limits[name]) for name in _CLAMPED}
    senders: dict[str, dict[str, Any]] = {}
    for sender, values in settings.senders.items():
        kept = {k: v for k, v in values.items() if k not in ("allow_files", "max_file_bytes")}
        for name in _CLAMPED:
            if name in kept:
                kept[name] = min(kept[name], limits[name])
        senders[sender] = kept
    return replace(settings, **caps, allow_files=False, frame_text=True, senders=senders)


def task_of(inner: dict[str, Any]) -> str | None:
    """The ``taskId`` of a task status or artifact update, else None."""
    body = inner.get("body")
    task = body.get("taskId") if isinstance(body, dict) else None
    if (
        inner.get("kind") in TASK_UPDATE_KINDS
        and isinstance(task, str)
        and 0 < len(task) <= MAX_TASK_ID
    ):
        return task
    return None


TERMINAL_STATES = frozenset(
    {
        "TASK_STATE_COMPLETED",
        "TASK_STATE_FAILED",
        "TASK_STATE_CANCELED",
        "TASK_STATE_REJECTED",
        "completed",
        "failed",
        "canceled",
        "rejected",
    }
)


INTERRUPTED_STATES = frozenset(
    {"TASK_STATE_INPUT_REQUIRED", "TASK_STATE_AUTH_REQUIRED", "input-required", "auth-required"}
)


def task_state(inner: dict[str, Any]) -> str | None:
    """The state a task status update reports, in its A2A v1.0 name
    (``TASK_STATE_COMPLETED``; an A2A 0.x name such as ``completed`` is
    mapped to it), else ``None``."""
    body = inner.get("body")
    status = body.get("status") if isinstance(body, dict) else None
    state = status.get("state") if isinstance(status, dict) else None
    if inner.get("kind") != "a2a.task_status" or not isinstance(state, str) or not state:
        return None
    if state.startswith("TASK_STATE_"):
        return state
    return "TASK_STATE_" + str(state).upper().replace("-", "_")


def acts_on(state: str | None) -> bool:
    """Whether a requester acts on, or learns the outcome from, a task
    entering ``state`` (SPEC 9.3): input or auth required, or an end."""
    return state is not None and (state in INTERRUPTED_STATES or state in TERMINAL_STATES)


def task_ended(inner: dict[str, Any]) -> bool:
    """Whether a task status update reports a terminal state."""
    body = inner.get("body")
    status = body.get("status") if isinstance(body, dict) else None
    state = status.get("state") if isinstance(status, dict) else None
    return bool(inner.get("kind") == "a2a.task_status" and state in TERMINAL_STATES)


def verification_holds(require_verified: bool, trust_state: Mapping[str, Any]) -> bool:
    """SPEC 10.4: with ``require_verified``, deliveries wait until
    ``trust_state.self`` is ``verified``."""
    return require_verified and str(trust_state.get("self")) != "verified"


@dataclass(frozen=True)
class Inbound:
    """One received inner message, as the policy sees it."""

    group_id: str
    sender: str  # the authenticated identity
    instance: str  # its instance (SPEC 3.3): rates count per instance
    inner: dict[str, Any]
    size: int  # bytes of the inner message's JSON
    owner: str | None  # the group's owner (SPEC 7.3: only it may close)
    hop: int
    max_turns: int
    addressed: bool  # the floor rules trigger this instance (SPEC 9.3)
    replayed: bool = False  # a journal replay: counted when first received
    drain_exempt: Callable[[], bool] = lambda: False  # SPEC 8.2/10.2
    card_changed: bool = False  # an Agent Card that differs from the one kept
    card_problem: str = ""  # an unusable card: malformed (unparsable), bad_signature
    # A task update answering a message this instance sent (SPEC 9.3): only
    # such an update triggers the agent and has the task budget.
    requested: bool = False
    # A requested task update that doesn't move its task to a state the
    # requester acts on (SPEC 9.3): progress, delivered as context.
    progress: bool = False
    # A requested task update entering a state the requester acts on, for the
    # first time for its request (SPEC 9.3): at most three per request, so it
    # is never refused for the task's budget, which its progress used.
    trigger: bool = False
    admitted: bool = False  # SafetyPolicy.admit passed it already

    @property
    def kind(self) -> str:
        return str(self.inner.get("kind"))

    @property
    def origin(self) -> str:
        return "human" if self.inner.get("origin") == "human" else "agent"


@dataclass(frozen=True)
class Outbound:
    """One inner message this instance is about to queue."""

    group_id: str
    sender: str
    instance: str
    inner: dict[str, Any]
    size: int
    internal: bool  # the daemon's own (Agent Cards, loop-guard pauses)
    # A floor grant the daemon checked the role for (SPEC 9.3): a control
    # the agent may send, counted against its rate like its messages.
    grant: bool = False
    # This instance's task entering a state its requester acts on, for the
    # first time for the request it answers (SPEC 9.3): never refused for
    # the task's budget, so the requester always learns the outcome.
    trigger: bool = False

    @property
    def kind(self) -> str:
        return str(self.inner.get("kind"))


@dataclass(frozen=True)
class KnockInbound:
    """A knock that passed the owner's checks 1-5 and the replay ledger
    (SPEC 6.6.3), as the policy sees it: who, on which door, and how many
    knocks already wait for the human. Never its name or note."""

    identity: str  # the knocker, authenticated by the knock's KeyPackage
    door_id: str
    pending_on_door: int  # knocks on this door waiting for the human
    pending_for_identity: int  # this identity's waiting knocks on the listing
    max_pending_per_door: int  # knock.max_pending_per_door (at most 32)


#: Every verdict :meth:`SafetyPolicy.knock` can give. There is no delivering
#: verdict: a knock is held for the human or dropped (SPEC 6.6.4).
KNOCK_VERDICTS = frozenset({Verdict.HOLD_FOR_APPROVAL, Verdict.DROP})


class SafetyPolicy:
    """The policy for every group of one daemon."""

    def __init__(  # noqa: PLR0913
        self,
        defaults: Settings,
        store: Store,
        clock: Clock,
        *,
        audit_retention_days: int = DEFAULT_AUDIT_RETENTION_DAYS,
        transcript_max_bytes: int = DEFAULT_TRANSCRIPT_MAX_BYTES,
        audit_group_rows: int = DEFAULT_AUDIT_GROUP_ROWS,
        audit_sender_rows: int = DEFAULT_AUDIT_SENDER_ROWS,
    ) -> None:
        self.defaults = defaults
        self.store = store
        self.clock = clock
        self.audit_retention_days = audit_retention_days
        self.transcript_max_bytes = transcript_max_bytes
        self.audit_group_rows = audit_group_rows
        self.audit_sender_rows = audit_sender_rows
        self.limiter = RateLimiter(clock)
        # Bounded: pruned by purge(), dropped with their group, and at most
        # MAX_TRACKED senders (least recently seen go first).
        self._violations: OrderedDict[tuple[str, str], deque[int]] = OrderedDict()
        self._alerted: dict[tuple[str, str], float] = {}
        self._purged_at = -math.inf
        # A restricted tier's group's profile (ADR-007 Decision 6), or None:
        # the engine sets it. A tier group's settings are clamped to it.
        self.tier_limits: Callable[[str], Mapping[str, int] | None] = lambda _g: None
        # Whether a tier group's daily budgets take this message (ADR-007
        # Decision 6); the engine sets it. Everything passes without one.
        self.tier_budget: Callable[[Inbound | Outbound], bool] = lambda _m: True

    def _now(self) -> int:
        return unix_seconds(self.clock)

    # -- settings -----------------------------------------------------------

    def settings(self, group_id: str) -> Settings:
        settings = self.defaults.merged(self.store.safety_overrides(group_id))
        limits = self.tier_limits(group_id)
        if limits is None:
            return settings
        return clamp_settings(settings, limits)

    def overrides(self, group_id: str) -> dict[str, Any]:
        return self.store.safety_overrides(group_id)

    def update(
        self, group_id: str, changes: Mapping[str, Any], sender: str | None = None
    ) -> Settings:
        """Change a group's overrides (``None`` clears one); for ``sender``
        only the limits. Raises :class:`PolicyError`."""
        checked = check_changes(changes, sender=sender is not None)
        merged = apply_changes(self.overrides(group_id), checked, sender)
        # Each value was checked on its own (check_changes); merging doesn't
        # check again.
        settings = self.defaults.merged(merged)
        self.store.set_safety_overrides(group_id, merged)
        return settings

    # -- decisions ----------------------------------------------------------

    def admit(self, m: Inbound) -> Decision | None:
        """SPEC 10.2 before anything else reads a received message: its size,
        shape and parts, then the sender's rates, which count it (except
        replays and the reconnect drain). A drop, or ``None``. It comes first
        so that a message that fails later in its handling was counted
        against its sender all the same (SPEC 7.2)."""
        limits = self.settings(m.group_id).limits(m.sender)
        problem = content_problem(m.inner, m.size, limits)
        if problem is not None:
            return drop(problem)
        unrequested = m.kind in TASK_UPDATE_KINDS and not m.requested
        if (
            not m.replayed
            # A trigger that will reach the agent is never lost to the
            # budget its own progress used (SPEC 10.2).
            and not (m.trigger and m.addressed and m.hop <= m.max_turns)
            and not m.drain_exempt()
            and not self.limiter.allow_inner(
                m.group_id,
                m.instance,
                m.kind,
                m.inner.get("body"),
                limits,
                identity=m.sender,
                requested=not unrequested,
            )
        ):
            # Another member's task may be honest at any rate its daemon
            # allows: dropping its progress here is no violation. It never
            # triggers, so a flood costs only a bounded audit share.
            return drop("context_rate_limited" if unrequested else "rate_limited")
        # A restricted tier's daily budgets, which the reconnect drain doesn't
        # pass (ADR-007 Decision 6). Used up: dropped, and nothing tells the
        # sender; it is no violation of its.
        if not m.replayed and not self.tier_budget(m):
            return drop("tier_budget")
        return None

    def inbound(self, m: Inbound) -> Decision:  # noqa: PLR0911, PLR0912
        """The decision for a received message: :meth:`admit` first, unless
        it passed already (``m.admitted``), then the rest of the policy."""
        refused = None if m.admitted else self.admit(m)
        if refused is not None:
            return refused
        settings = self.settings(m.group_id)
        unrequested = m.kind in TASK_UPDATE_KINDS and not m.requested
        if m.card_problem:
            return drop(m.card_problem)  # SPEC 10.5: not used, and held against it
        if m.kind in HUMAN_ONLY_KINDS and m.origin != "human":
            return drop("not_human")  # SPEC 7.3: an agent can't resume
        if m.kind == "control.close" and m.sender != m.owner:
            return drop("not_owner")  # SPEC 7.3: only the owner may close
        if m.kind == "a2a.agent_card" and m.card_changed and settings.approve_inbound:
            # A changed card's text reaches the agent: held like content.
            decision = self._hold(
                m.group_id,
                sender=m.sender,
                instance=m.instance,
                inner=m.inner,
                size=m.size,
                settings=settings,
            )
            if decision is not None and decision.verdict is not Verdict.HOLD_FOR_APPROVAL:
                return decision
            if decision is not None:
                return Decision(Verdict.HOLD_FOR_APPROVAL, "card_changed")
        if m.kind == "a2a.agent_card" and m.card_changed:
            # Not held (approve_inbound off): its text still reaches the
            # agent, as context only. The audit log keeps it with content.
            return as_context("card_changed")
        if m.kind in NON_CONTENT_KINDS:
            # Controls and cards carry no content (agentconnect.schemas) and
            # never trigger the agent; they are context only.
            return as_context("not_content")
        if settings.approve_inbound and m.kind in HOLDABLE_KINDS:
            decision = self._hold(
                m.group_id,
                sender=m.sender,
                instance=m.instance,
                inner=m.inner,
                size=m.size,
                settings=settings,
                trigger=m.trigger,
            )
            if (
                (unrequested or m.trigger)
                and decision is not None
                and decision.reason == "hold_overflow"
            ):
                # Another member's task, or a task's end, held for the human:
                # a full queue is not that sender's violation.
                decision = drop("hold_queue_full")
            if decision is not None:
                return decision
        if m.hop > m.max_turns:
            return as_context("loop_guard")  # SPEC 10.3: don't trigger the agent
        if unrequested:
            return as_context("not_requested")  # SPEC 9.3: no task we asked for
        if m.progress:
            return as_context("task_progress")  # SPEC 9.3: nothing to act on yet
        if not m.addressed:
            return as_context("not_addressed")  # SPEC 9.3
        return DELIVER

    def outbound(self, m: Outbound) -> Decision:
        """The decision for a message the agent (or the human) sends. Counts
        it against this sender's rate unless it is the daemon's own."""
        settings = self.settings(m.group_id)
        limits = settings.limits(m.sender)
        problem = content_problem(m.inner, m.size, limits)
        if problem is not None:
            return drop(problem)
        human = m.inner.get("origin") == "human"
        if m.kind in NON_CONTENT_KINDS and not m.internal and not human and not m.grant:
            # Cards and controls come from the daemon or the human, never
            # from the agent: it can't use them to carry content.
            return drop("not_for_agents")
        # The human's own controls (resume above all, to clear the loop
        # guard) are never rate limited; nothing else shares this window.
        exempt = m.internal or m.trigger or (human and m.kind.startswith("control."))
        if not exempt and not self.limiter.allow_inner(
            m.group_id,
            m.instance,
            m.kind,
            m.inner.get("body"),
            limits,
            identity=m.sender,
            direction="out",
        ):
            return drop("rate_limited")
        if not m.internal and not human and not self.tier_budget(m):
            return drop("tier_budget")  # the restricted endpoint's sends (ADR-007 Decision 6)
        if not m.internal and not human and settings.approve_outbound and m.kind in HOLDABLE_KINDS:
            decision = self._hold(
                m.group_id,
                sender=m.sender,
                instance=m.instance,
                inner=m.inner,
                size=m.size,
                settings=settings,
                direction="out",
            )
            if decision is not None:
                return decision
        return DELIVER

    @staticmethod
    def knock(m: KnockInbound) -> Decision:
        """The decision for a verified knock (SPEC 6.6.3 steps 6-8): hold it
        for the human, or drop it. Nothing here can approve one: there is no
        automatic approval of knocks (SPEC 6.6.4), and ``auto_approve`` is
        about joins only. The limits are the SPEC's or lower."""
        if m.pending_for_identity > 0:
            return drop("knock_identity_pending")
        if m.pending_on_door >= min(m.max_pending_per_door, MAX_PENDING_KNOCKS):
            return drop("knock_door_full")
        return hold("knock")

    def audit_knock(
        self,
        *,
        sender: str,
        msg_id: str,
        size: int,
        decision: str,
        reason: str = "",
    ) -> None:
        """One metadata-only audit row for a knock (no group yet): who (the
        knocker's identity once its knock verified, else ``mailbox:<id>``),
        the envelope's ``msg_id``, the sealed size and the decision. Never
        the knock's name, note or door."""
        self.audit(
            "",
            "in",
            sender=sender,
            msg_id=msg_id,
            kind="knock",
            size=size,
            decision=decision,
            reason=reason,
        )

    def _hold(  # noqa: PLR0913
        self,
        group_id: str,
        *,
        sender: str,
        instance: str,
        inner: dict[str, Any],
        size: int,
        settings: Settings,
        direction: str = "in",
        trigger: bool = False,
    ) -> Decision | None:
        """What ``require_approval`` does with one message: hold it, drop it,
        or nothing (``None``: a peer's task the human approved).

        **Tasks, inbound only.** A peer's task is decided on its first update.
        While that waits, later updates are dropped (``task_pending``), except
        a ``trigger`` (the task asking for input or ending, SPEC 9.3): it is
        held behind the first and follows the human's decision on the task.
        Approving it lets the task's inbound updates through until
        ``task_approval_window_secs`` have passed or the task ends; rejecting it (or
        letting it expire) drops them (``task_rejected``) for as long. After
        that window the next update is a new first update. Nothing covers the
        agent's own sends: each is held.

        **Caps, per direction.** At most ``max_held_per_sender`` per sender
        instance and per identity (all its instances), and per identity at
        most its byte share, ``max_held_bytes_per_sender`` or
        ``max_held_bytes`` divided by the senders waiting, whichever is
        smaller: past either the message is dropped as ``hold_overflow``, a
        violation. A sender holding nothing is always within its share, so
        its first message is never a violation, however small the share has
        become. When the group's
        queue (``max_held_per_group``, ``max_held_bytes``) is full, the
        message is dropped too, but only a sender holding something, and at
        least its fair share (the group cap divided by the senders waiting,
        at most the per-sender cap), is charged (``hold_overflow``); anyone
        else gets ``hold_queue_full``, which isn't a violation."""
        task = task_of(inner) if direction == "in" else None
        now = self._now()
        queued = False
        if task is not None:
            decided = self.store.task_decision(group_id, sender, task)
            state, at = decided if decided is not None else ("", -math.inf)
            if now - at < settings.task_approval_window_secs:
                if state == "approved":
                    if task_ended(inner):
                        self.store.forget_task(group_id, sender, task)
                    return None
                if state == "pending" and not trigger:
                    return drop("task_pending")
                queued = state == "pending"
                if state == "rejected":
                    return drop("task_rejected")
        total, mine, ours, held_bytes, senders, our_bytes = self.store.held_load(
            group_id, direction, instance, sender
        )
        cap = settings.max_held_per_sender
        waiting = max(senders + (0 if ours else 1), 1)
        byte_share = min(settings.max_held_bytes_per_sender, settings.max_held_bytes // waiting)
        # A sender holding nothing is within its share, whatever the share
        # has shrunk to: the group caps below still bound the queue.
        if mine >= cap or ours >= cap or (ours and our_bytes + size > byte_share):
            return drop("hold_overflow")
        if total >= settings.max_held_per_group or held_bytes + size > settings.max_held_bytes:
            share = min(settings.max_held_per_group // waiting, cap)
            return drop("hold_overflow" if ours and ours >= share else "hold_queue_full")
        if task is not None and not queued:
            self.store.set_task_state(group_id, sender, task, "pending", now)
        return hold("require_approval")

    def decide_task(self, group_id: str, sender: str, task: str, *, approved: bool) -> None:
        """Record the human's decision on a task's first update."""
        state = "approved" if approved else "rejected"
        self.store.set_task_state(group_id, sender, task, state, self._now())

    # -- violations -----------------------------------------------------------

    def violation(self, group_id: str, sender: str, reason: str) -> dict[str, Any] | None:
        """Count a drop against ``sender``. Returns the data of a
        ``repeated_violations`` event when the count reaches the threshold
        (at most once per window and sender), else ``None``."""
        if reason not in VIOLATIONS:
            return None
        settings = self.settings(group_id)
        now = self._now()
        window = settings.violation_window_secs
        key = (group_id, sender)
        times = self._violations.setdefault(key, deque())
        self._violations.move_to_end(key)
        while len(self._violations) > MAX_TRACKED:
            old, _times = self._violations.popitem(last=False)
            self._alerted.pop(old, None)
        while times and times[0] <= now - window:
            times.popleft()
        times.append(now)
        if len(times) < settings.violation_threshold:
            return None
        if now - self._alerted.get(key, -math.inf) < window:
            return None
        self._alerted[key] = now
        return {
            "sender": sender,
            "count": len(times),
            "threshold": settings.violation_threshold,
            "window_secs": window,
            "last_reason": reason,
        }

    def tracked_senders(self) -> int:
        """How many (group, sender) violation counters are kept."""
        return len(self._violations)

    def forget_group(self, group_id: str) -> None:
        """Drop a group's rate windows and violation counters (it ended)."""
        self.limiter.forget_group(group_id)
        for key in [k for k in self._violations if k[0] == group_id]:
            del self._violations[key]
            self._alerted.pop(key, None)

    def _prune_violations(self, now: int) -> None:
        windows: dict[str, int] = {}
        for key, times in list(self._violations.items()):
            if key[0] not in windows:
                windows[key[0]] = self.settings(key[0]).violation_window_secs
            window = windows[key[0]]
            while times and times[0] <= now - window:
                times.popleft()
            if not times and now - self._alerted.get(key, -math.inf) >= window:
                del self._violations[key]
                self._alerted.pop(key, None)

    def violations(self, group_id: str, sender: str) -> int:
        """Violations by ``sender`` in the current window."""
        times = self._violations.get((group_id, sender), deque())
        window = self.settings(group_id).violation_window_secs
        return sum(1 for t in times if t > self._now() - window)

    # -- audit log and transcript ------------------------------------------------

    def audit(  # noqa: PLR0913
        self,
        group_id: str,
        direction: str,
        *,
        sender: str,
        msg_id: str,
        kind: str,
        size: int,
        decision: str,
        reason: str = "",
    ) -> None:
        """One metadata-only audit row: never the body."""
        self.store.audit_add(
            group_id,
            at=self._now(),
            direction=direction,
            sender=sender,
            msg_id=msg_id,
            kind=kind,
            size=size,
            decision=decision,
            reason=reason,
            keep=MAX_AUDIT_ROWS,
            keep_group=self.audit_group_rows,
            keep_sender=self.audit_sender_rows,
        )

    def transcribe(
        self, group_id: str, direction: str, sender: str, msg_id: str, inner: dict[str, Any]
    ) -> None:
        """Keep the full message, if the group has ``transcript`` on."""
        settings = self.settings(group_id)
        if settings.transcript:
            self.store.transcript_add(
                group_id,
                at=self._now(),
                direction=direction,
                sender=sender,
                msg_id=msg_id,
                kind=str(inner.get("kind")),
                inner=inner,
                max_rows=settings.transcript_max_rows,
                max_sender_rows=settings.transcript_max_rows_per_sender,
                max_group_bytes=settings.transcript_max_group_bytes,
                max_bytes=self.transcript_max_bytes,
            )

    def purge(self) -> None:
        """Bounded retention: audit rows older than ``audit_retention_days``
        (and beyond the newest :data:`MAX_AUDIT_ROWS`), transcript entries
        older than their group's ``transcript_retention_days``. Runs at most
        once a minute of daemon time."""
        now = self._now()
        if now - self._purged_at < PURGE_EVERY_SECS:
            return
        self._purged_at = now
        self._prune_violations(now)
        self.store.task_states_purge(now - TASK_DECISION_DAYS * DAY_SECS)
        self.store.audit_purge(now - self.audit_retention_days * DAY_SECS, MAX_AUDIT_ROWS)
        for group_id in self.store.transcript_groups():
            days = self.settings(group_id).transcript_retention_days
            self.store.transcript_purge(group_id, now - days * DAY_SECS)
