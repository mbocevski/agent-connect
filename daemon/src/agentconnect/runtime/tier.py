"""The restricted profile (ADR-007 Decision 6).

A restricted tier's group is held to these limits, whatever its safety
policy and group policy say: each value is a default the human may change
for a rule with the restricted profile, in its caps' ``restricted``, up to
its ceiling, and no setting goes past a ceiling. A stored value that isn't
valid gives the defaults (they are the low ones). The lifetime holds for
every connection in a tier group, whatever rule made it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

KIB = 1024
MIB = 1024 * KIB
DAY = 86_400


@dataclass(frozen=True)
class Limit:
    name: str
    default: int
    ceiling: int


#: ADR-007 Decision 6's table: the defaults, and the ceilings.
LIMITS = (
    Limit("max_message_bytes", 16 * KIB, 64 * KIB),
    # Per sender instance, per minute.
    Limit("sender_per_minute", 4, 30),
    Limit("connection_messages_per_day", 100, 1000),
    Limit("rule_messages_per_day", 1000, 10_000),
    Limit("rule_bytes_per_day", 16 * MIB, 256 * MIB),
    # Per task, per minute.
    Limit("task_per_minute", 20, 300),
    Limit("connection_task_updates_per_day", 200, 2000),
    # What the restricted endpoint sends, per connection.
    Limit("endpoint_sends_per_day", 100, 1000),
    Limit("max_agent_turns", 4, 20),
    # The stranger and this instance: no replicas.
    Limit("max_members", 2, 2),
    Limit("lifetime_secs", DAY, 7 * DAY),
)
LIMIT = {x.name: x for x in LIMITS}


def restricted_limits(raw: Mapping[str, Any] | None = None) -> dict[str, int]:
    """The profile's values: the defaults, with ``raw``'s changes. Raises
    ``ValueError`` for an unknown name, or a value that isn't a whole number
    from 1 to its ceiling."""
    out = {x.name: x.default for x in LIMITS}
    for name, value in (raw or {}).items():
        limit = LIMIT.get(name)
        if limit is None:
            msg = f"unknown restricted limit {name!r}"
            raise ValueError(msg)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= limit.ceiling:
            msg = f"{name} must be a whole number from 1 to {limit.ceiling}"
            raise ValueError(msg)
        out[name] = value
    return out
