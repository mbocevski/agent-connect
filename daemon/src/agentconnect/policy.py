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

from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from typing import Any

from agentconnect.limits import (
    DEFAULT_MAX_FILE_BYTES,
    GROUP_PER_MINUTE,
    GROUP_TASK_PER_MINUTE,
    IDENTITY_RATE_MULTIPLE,
    MAX_MESSAGE_BYTES,
    SENDER_PER_MINUTE,
    TASK_PER_MINUTE,
    Limits,
)

APPROVAL_MODES = ("off", "inbound", "outbound", "both")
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
DEFAULT_VIOLATION_THRESHOLD = 10
DEFAULT_VIOLATION_WINDOW_SECS = 600
DEFAULT_AUDIT_RETENTION_DAYS = 30
MAX_PENDING_KNOCKS = 32  # SPEC 6.6.3 step 7, per door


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
