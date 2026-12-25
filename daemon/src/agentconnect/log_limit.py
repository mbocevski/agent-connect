"""How many lines of a kind are logged (the runtime's ``log::limit``).

What a relay sends decides how often some lines are logged, so without a
limit a hostile one fills the log, and the disk behind it. Every line has
one, whatever logged it: a line added later has it too. A reconnect gives
nothing back, as the limit knows no connections.

A line's kind is its event name, and for an ``event`` line its type too
(:func:`kind_of`), so a flood of one type leaves the others theirs. Each kind
has a budget, and within it each group a smaller one: a flood about one group
is stopped by the group's, and leaves the kind's to the other groups. A relay
that makes up groups reaches the kind's budget, and no further. It can't make
up kinds: names and types are the runtime's own.
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: The lines of one kind that may come at once.
KIND_BURST = 200.0
#: The lines of one kind about one group that may come at once.
GROUP_BURST = 40.0
#: The seconds after which a spent line is given back.
REFILL_SECS = 5.0
#: The groups a kind has a budget for at a time. A group beyond them has the
#: kind's only.
MAX_GROUPS = 256
#: The seconds between two reports of how many lines of a kind were left out.
REPORT_SECS = 60.0
#: The kinds without a limit: lines that nothing a relay or a peer sends can
#: bring about. The runtime's start and stop and what they set up, what the
#: human or the agent asked for, and the log's own reports. A line is added
#: here only if that holds at every place that logs it. A store that fails is
#: not here: many of its lines come once per frame. The same list as the
#: runtime's ``limit::UNLIMITED``.
UNLIMITED = frozenset(
    {
        "a2a_facade_started",
        "adapter_close_failed",
        "agent_dir_published",
        "api_listening",
        "api_tls_certificate",
        "api_tls_renewal_failed",
        "config_warning",
        "daemon_started",
        "daemon_stopped",
        "group_adapters_set",
        "group_created",
        "knock_queued",
        "log_lines_left_out",
        "mcp_session",
        "node_log_dropped",
        "restricted_dir_published",
        "stop_flush_store_failed",
        "stop_overdue",
        "stop_waiting",
    }
)
#: The line a runtime's stop ends with: what was left out is reported before
#: it, due or not.
LAST_LINE = "daemon_stopped"


def kind_of(event: str, type_: object) -> str:
    """The kind of a line named ``event`` with the field ``type``, if any."""
    return f"event/{type_}" if event == "event" and type_ is not None else event


@dataclass
class _Bucket:
    left: float
    at: float

    def refilled(self, burst: float, now: float) -> float:
        """The lines left at ``now``, what was given back since included."""
        since = max(now - self.at, 0.0)
        self.left = min(burst, self.left + since / REFILL_SECS)
        self.at = now
        return self.left


@dataclass
class _Kind:
    all: _Bucket
    groups: dict[str, _Bucket] = field(default_factory=dict)
    left_out: int = 0
    #: When the lines left out are reported, once there are any.
    report_at: float = 0.0

    def admits(self, group: str | None, now: float) -> bool:
        if self.all.refilled(KIND_BURST, now) < 1.0:
            return False
        if group is not None:
            if group not in self.groups and len(self.groups) >= MAX_GROUPS:
                # One whose budget is full again needs no entry.
                self.groups = {
                    g: b
                    for g, b in self.groups.items()
                    if b.refilled(GROUP_BURST, now) < GROUP_BURST
                }
            if group in self.groups or len(self.groups) < MAX_GROUPS:
                own = self.groups.setdefault(group, _Bucket(GROUP_BURST, now))
                if own.refilled(GROUP_BURST, now) < 1.0:
                    return False
                own.left -= 1.0
        self.all.left -= 1.0
        return True


class Limit:
    """The budgets of every kind of line. ``now`` is in seconds, from any
    start. Not thread-safe: the log holds its lock."""

    def __init__(self) -> None:
        self._kinds: dict[str, _Kind] = {}

    def admits(self, event: str, group: str | None, now: float) -> bool:
        """Whether a line of the kind ``event``, about ``group`` if it has
        one, is logged. One that isn't is counted."""
        if event in UNLIMITED:
            return True
        kind = self._kinds.get(event)
        if kind is None:
            kind = self._kinds[event] = _Kind(_Bucket(KIND_BURST, now))
        if kind.admits(group, now):
            return True
        if not kind.left_out:
            kind.report_at = now + REPORT_SECS
        kind.left_out += 1
        return False

    def due(self, before: str, now: float) -> list[tuple[str, int]]:
        """The kinds whose lines left out are to be reported before a line
        named ``before`` at ``now``, each with their count, by name. The counts
        start again."""
        due = []
        for name, kind in sorted(self._kinds.items()):
            if kind.left_out and (before == LAST_LINE or now >= kind.report_at):
                due.append((name, kind.left_out))
                kind.left_out = 0
        return due
