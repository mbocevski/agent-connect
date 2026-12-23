"""Contract vectors ``testdata/runtime-check-joins.json``: the Python engine
makes the calls the file has for each case of the reconnect check of pending
joins (``Engine.check_joins``, SPEC 4.3). The file is written by the Rust test
that replays it (``runtime/tests/check_joins_vectors.rs``, ``TESTING.md``), so
this replay is what holds it to the Python, for as long as there is one.

The real ``check_joins`` and ``_welcome_waiting`` run on a stand-in engine
whose store, relay, secret forgetting and events are recorded.
"""

from __future__ import annotations

import asyncio
import json
import types
from pathlib import Path
from typing import Any

import pytest

from agentconnect.relay import RelayError
from agentconnect.runtime.engine import WELCOME_WAITING, Engine

FILE = Path(__file__).resolve().parents[2] / "testdata" / "runtime-check-joins.json"
VECTORS = json.loads(FILE.read_text(encoding="utf-8"))


def _engine(case: dict[str, Any], calls: list[list[Any]]) -> Any:
    kv: dict[str, str] = {}
    if case["waiting"] is not None:
        kv[WELCOME_WAITING] = case["waiting"]
    joins = {j["invite_id"]: j for j in case["joins"]}
    for j in case["joins"]:
        if j["seen"] is not None:
            kv[f"join_closed/{j['invite_id']}"] = j["seen"]

    def kv_get(key: str) -> str | None:
        calls.append(["kv_get", key])
        return kv.get(key)

    def kv_set(key: str, value: str) -> None:
        calls.append(["kv_set", key, value])
        kv[key] = value

    def pending_joins() -> list[dict[str, Any]]:
        calls.append(["pending_joins"])
        return [{"invite_id": j["invite_id"], "meta": dict(j["meta"])} for j in case["joins"]]

    def join_status(invite_id: str) -> tuple[str, str | None] | None:
        calls.append(["join_status", invite_id])
        state: list[Any] | None = joins[invite_id]["state"]
        if state is None:
            return None
        status, group_id = state
        return str(status), None if group_id is None else str(group_id)

    def finish_join(invite_id: str, status: str, group_id: str | None = None) -> None:
        calls.append(["finish_join", invite_id, status, group_id])

    async def invite_meta(invite_id: str) -> dict[str, Any]:
        calls.append(["invite_meta", invite_id])
        answer = joins[invite_id]["answer"]
        if "error" in answer:
            raise RelayError(answer["error"], "the relay's words")
        return dict(answer)

    def forget_secret(name: str) -> None:
        calls.append(["forget_secret", name])

    async def emit(group_id: str | None, kind: str, **data: Any) -> None:
        calls.append(["emit", group_id, kind, data])

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(
            kv_get=kv_get,
            kv_set=kv_set,
            pending_joins=pending_joins,
            join_status=join_status,
            finish_join=finish_join,
        ),
        rest=types.SimpleNamespace(invite_meta=invite_meta),
        now=lambda: VECTORS["now"],
        emit=emit,
        _forget_secret=forget_secret,
    )
    engine._welcome_waiting = types.MethodType(Engine._welcome_waiting, engine)
    engine._expire_join = types.MethodType(Engine._expire_join, engine)
    return engine


def _checked(case: dict[str, Any]) -> tuple[list[list[Any]], str | None, int | None]:
    """The calls the engine makes in ``case``, what it raises and when the check
    is due again."""
    calls: list[list[Any]] = []
    try:
        due = asyncio.run(Engine.check_joins(_engine(case, calls), ends=case["ends"]))
    except ValueError as e:
        return calls, type(e).__name__, None
    return calls, None, due


#: Where the two are known to differ, at a join's kept time that can't be right:
#: the Rust, whose values the file has, counts from now, keeps that and goes on.
#: The Python stops at one that isn't a number, and waits for one in the future.
#: A failure in another case is a difference to look at, not one to add here.
STOPS = ("seen_not_a_number", "drawn_98", "drawn_118")
WAITS = "seen_closed_a_second_ahead"


def _case(name: str) -> dict[str, Any]:
    (case,) = [c for c in VECTORS["cases"] if c["name"] == name]
    return dict(case)


@pytest.mark.parametrize(
    "case",
    [c for c in VECTORS["cases"] if c["name"] not in (*STOPS, WAITS)],
    ids=lambda c: c["name"],
)
def test_the_python_checks_the_pending_joins_as_recorded(case: dict[str, Any]) -> None:
    assert _checked(case) == (case["calls"], case["raised"], case["due"])


@pytest.mark.parametrize("name", STOPS)
def test_the_python_stops_at_a_kept_time_that_is_not_a_number(name: str) -> None:
    """Up to there it makes the same calls."""
    case = _case(name)
    calls, raised, _ = _checked(case)
    assert raised == "ValueError"
    assert case["raised"] is None
    assert calls == case["calls"][: len(calls)]
    assert len(calls) < len(case["calls"])


def test_the_python_waits_for_a_kept_time_in_the_future() -> None:
    """It keeps no other, and is due 60 seconds after it."""
    case, now = _case(WAITS), VECTORS["now"]
    assert _checked(case) == (case["calls"][:-1], None, now + 61)
    assert case["calls"][-1] == ["kv_set", "join_closed/inv-0", str(now)]
    assert case["due"] == now + 60
