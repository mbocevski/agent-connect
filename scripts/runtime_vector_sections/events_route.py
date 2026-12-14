"""Vectors of the runtime-events-route.json file: the events route's JSON
answer (``GET /v0/events`` without ``Accept: text/event-stream``), the
Python's own ``ApiServer._events`` and ``AgentApi.events`` over a stand-in
store that records each read, for the node's route
(``runtime/src/node/api/events.rs``).

The store's readers are pinned by ``runtime-events.json``; these pin the
route layer:

- ``ints``: how ``after`` is read, Python's ``int()`` of the query string:
  its value, or ``null`` where ``int()`` raises (the API answers that ``400
  bad_request``). Seeded strings of signs, spaces, underscores and the
  digits of several scripts, each answered the same by every Python this
  project supports. ``stricter``: ``int()`` reads it, but the Rust route
  refuses it, deliberately: it reads ASCII digits, a sign and C's
  ``isspace`` spaces only, never underscores, other scripts' digits or
  non-ASCII spaces.
- ``cases``: the caller (``human``, ``agent`` or ``restricted``), the query
  (``after``, ``group``) and the purge marks, and what the store was asked
  (the reader, ``after`` and the group, and the human's read mark) and the
  answer's ``gap`` and ``oldest_available``.
"""

import asyncio
import random
import re
import types
from typing import Any

FILE = "runtime-events-route.json"

_PIECES = [
    "0",
    "7",
    "42",
    "\uff11\uff12",
    "٣",
    "߁",
    "\U0001d7d7",
    "_",
    "__",
    "+",
    "-",
    " ",
    "\t",
    "　",
    "\x1c",
    "\x85",
    "\u200b",
    "x",
    "1e3",
    "0x1",
    ".",
    "Ⅳ",
    "²",
    "9223372036854775807",
    "9223372036854775808",
]


# What the Rust route reads: C's isspace spaces around an optional sign and
# ASCII digits.
_STRICT = re.compile(r"[ \t\n\v\f\r]*[+-]?[0-9]+[ \t\n\v\f\r]*")


def _read(raw: str) -> dict[str, Any]:
    value = _int(raw)
    strict = _STRICT.fullmatch(raw) is not None
    if strict and value is None:
        raise RuntimeError(f"the Rust route would read what int() refuses: {raw!r}")
    return {"raw": raw, "int": value, "stricter": value is not None and not strict}


def _int(raw: str) -> int | None:
    try:
        return int(raw)
    except ValueError:
        return None


class _Store:
    """A stand-in store: each read recorded, answered with one event when
    ``rows``; the purge marks as given."""

    def __init__(self, calls: list[Any], rows: bool, purged: tuple[int, int, int]) -> None:
        self._calls, self._rows, self._purged = calls, rows, purged

    def _read(self, reader: str, after: int, group_id: str | None) -> list[dict[str, Any]]:
        self._calls.append({"reader": reader, "after": after, "group": group_id})
        return [{"seq": after + 1}, {"seq": after + 3}] if self._rows else []

    def events(self, after: int = 0, group_id: str | None = None) -> list[dict[str, Any]]:
        return self._read("all", after, group_id)

    def agent_events(self, after: int = 0, group_id: str | None = None) -> list[dict[str, Any]]:
        return self._read("agent", after, group_id)

    def restricted_events(
        self, after: int = 0, group_id: str | None = None
    ) -> list[dict[str, Any]]:
        return self._read("restricted", after, group_id)

    def events_read(self, seq: int) -> None:
        self._calls.append({"read": seq})

    def events_purged(self) -> tuple[int, int]:
        return self._purged[0], self._purged[1]

    def restricted_purged(self) -> int:
        return self._purged[2]


def _case(scope: str, query: dict[str, str], rows: bool, purged: tuple[int, int, int]) -> Any:
    from agentconnect.runtime.agent import AgentApi  # noqa: PLC0415
    from agentconnect.runtime.api import SCOPE, ApiServer  # noqa: PLC0415

    calls: list[Any] = []
    store = _Store(calls, rows, purged)
    engine = types.SimpleNamespace(store=store)
    agent = AgentApi(engine)  # ty: ignore[invalid-argument-type]
    restricted = AgentApi(engine, restricted=True)  # ty: ignore[invalid-argument-type]
    server = types.SimpleNamespace(daemon=engine, agent=agent, restricted_agent=restricted)
    server._agent = types.MethodType(ApiServer._agent, server)
    handler = types.MethodType(ApiServer._events, server)
    case: dict[str, Any] = {"caller": scope, "query": query, "rows": rows, "purged": purged}
    try:
        answer = asyncio.run(handler({SCOPE: scope, **query}, {}))
    except ValueError:
        return {**case, "error": "bad_request"}
    return {
        **case,
        "calls": calls,
        "gap": answer["gap"],
        "oldest_available": answer["oldest_available"],
    }


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 6143)  # noqa: S311 - test vectors, not secrets
    ints = []
    for _ in range(400):
        raw = "".join(rng.choice(_PIECES) for _ in range(rng.randint(0, 4)))
        ints.append(_read(raw))
    for raw in ["", " 5 ", "+0", "-0", "1_000", "1__0", "_1", "1_", "٣_٣", "-9223372036854775808"]:
        ints.append(_read(raw))
    cases = []
    for scope in ("human", "agent", "restricted"):
        for query in (
            {},
            {"after": "5"},
            {"after": ""},
            {"after": "x"},
            {"group": "g1"},
            {"group": ""},
            {"after": "2", "group": "g1"},
        ):
            for rows in (True, False):
                for purged in ((0, 0, 0), (9, 4, 1)):
                    cases.append(_case(scope, query, rows, purged))
    return {
        "about": "ApiServer._events (JSON) and AgentApi.events over a stand-in store; "
        "Python's int() of the after query, and where the Rust route reads it more strictly",
        "ints": ints,
        "cases": cases,
    }
