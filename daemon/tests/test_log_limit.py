"""What a relay sends can't fill the log: every kind of line has a budget."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agentconnect import log, log_limit
from agentconnect.log_limit import (
    GROUP_BURST,
    KIND_BURST,
    LAST_LINE,
    MAX_GROUPS,
    UNLIMITED,
    Limit,
    kind_of,
)


def passed(limit: Limit, event: str, group: str | None, n: int, now: float) -> int:
    return sum(limit.admits(event, group, now) for _ in range(n))


def test_a_kind_is_logged_up_to_its_budget_and_then_as_it_comes_back() -> None:
    limit = Limit()
    assert limit.admits("relay_frame_ignored", None, 0)
    assert passed(limit, "relay_frame_ignored", None, 10_000, 0) == KIND_BURST - 1
    assert limit.admits("envelope_malformed", None, 0)  # another kind has its own
    assert passed(limit, "relay_frame_ignored", None, 10_000, 50) == 10
    # Never more than a full budget, however long it was quiet.
    assert passed(limit, "relay_frame_ignored", None, 10_000, 1e9) == KIND_BURST


def test_a_flood_about_one_group_leaves_the_others_theirs() -> None:
    limit = Limit()
    assert passed(limit, "event", "a", 10_000, 0) == GROUP_BURST
    assert passed(limit, "event", "b", 10, 0) == 10
    assert passed(limit, "event", None, 10, 0) == 10


def test_made_up_groups_get_no_more_than_the_kinds_budget() -> None:
    limit = Limit()
    assert sum(limit.admits("event", f"g{i}", 0) for i in range(10_000)) == KIND_BURST


def test_a_spent_group_isnt_forgotten_when_others_crowd_it_out() -> None:
    limit = Limit()
    assert passed(limit, "event", "a", 100, 0) == GROUP_BURST
    for i in range(3 * MAX_GROUPS):
        limit._kinds["event"].all.left = KIND_BURST
        assert limit.admits("event", f"g{i}", 0)
    limit._kinds["event"].all.left = KIND_BURST
    assert not limit.admits("event", "a", 0)


def test_what_was_left_out_is_reported_once_a_minute() -> None:
    limit = Limit()
    passed(limit, "b", None, 205, 0)
    passed(limit, "a", None, 201, 0)
    assert limit.due("x", 59) == []
    assert limit.due("x", 60) == [("a", 1), ("b", 5)]
    assert limit.due("x", 1000) == []


def test_a_stop_reports_it_at_once() -> None:
    limit = Limit()
    passed(limit, "a", None, 201, 0)
    assert limit.due(LAST_LINE, 0) == [("a", 1)]


def test_a_line_no_peer_can_bring_about_has_no_limit() -> None:
    limit = Limit()
    for event in UNLIMITED:
        assert passed(limit, event, None, 1000, 0) == 1000


def test_each_type_of_event_has_a_budget_of_its_own() -> None:
    """A relay that repeats one can't keep another out of the log."""
    gap, removed = (kind_of("event", t) for t in ("application_gap", "member_removed"))
    limit = Limit()
    assert passed(limit, gap, "a", 10_000, 0.0) == GROUP_BURST
    assert passed(limit, removed, "a", 5, 0.0) == 5
    assert limit.due(LAST_LINE, 0.0) == [("event/application_gap", 10_000 - GROUP_BURST)]
    # Only an event's: another line's `type` may be anything.
    assert kind_of("relay_frame_ignored", "made-up") == "relay_frame_ignored"
    assert kind_of("event", None) == "event"


def test_both_runtimes_have_the_same_limits() -> None:
    source = Path(__file__).parents[2] / "runtime/src/log/limit.rs"
    rust = source.read_text(encoding="utf-8")
    listed = re.search(r"UNLIMITED: \[&str; \d+\] = \[(.*?)\];", rust, re.DOTALL)
    assert listed is not None
    assert set(re.findall(r'"(\w+)"', listed[1])) == UNLIMITED
    for name in ("KIND_BURST", "GROUP_BURST", "REFILL_SECS", "MAX_GROUPS", "REPORT_SECS"):
        value = re.search(rf"pub const {name}: \w+ = ([\d.]+);", rust)
        assert value is not None
        assert float(value[1]) == getattr(log_limit, name)


def test_the_log_leaves_a_flood_out_and_says_how_much(monkeypatch: pytest.MonkeyPatch) -> None:
    logged = io.StringIO()
    monkeypatch.setattr(log, "sys", SimpleNamespace(stderr=logged))
    now = [0.0]
    monkeypatch.setattr(log.LIMITED, "now", lambda: now[0])

    def lines() -> list[dict[str, Any]]:
        out = [json.loads(line) for line in logged.getvalue().splitlines()]
        logged.seek(0)
        logged.truncate()
        return out

    try:
        for _ in range(5000):
            log.get("test").info("relay_frame_ignored", t="other", code="")
        assert len(lines()) == KIND_BURST
        log.get("test").info("daemon_stopped")
        told, own = lines()
    finally:
        log.LIMITED.reset()
    assert (told["event"], told["type"], told["count"]) == (
        "log_lines_left_out",
        "relay_frame_ignored",
        5000 - KIND_BURST,
    )
    assert (told["level"], own["event"]) == ("warning", "daemon_stopped")
