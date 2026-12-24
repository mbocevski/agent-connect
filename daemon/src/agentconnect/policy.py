"""The settings of the safety policy: their names, types, defaults and bounds.

The node applies the policy (``runtime/src/policy.rs``): one decision for every
message, made before any adapter sees it (SPEC §10). The Python side reads the
settings from the configuration and documents them.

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

from dataclasses import dataclass
from typing import Any

from agentconnect.limits import (
    DEFAULT_MAX_FILE_BYTES,
    GROUP_PER_MINUTE,
    GROUP_TASK_PER_MINUTE,
    IDENTITY_RATE_MULTIPLE,
    MAX_MESSAGE_BYTES,
    SENDER_PER_MINUTE,
    TASK_PER_MINUTE,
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
