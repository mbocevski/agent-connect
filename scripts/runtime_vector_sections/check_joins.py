"""Vectors of the runtime-check-joins.json file: what the Python engine's
reconnect check of pending joins does (``Engine.check_joins``, SPEC 4.3),
for ``runtime/src/joins/check.rs`` (``runtime/tests/check_joins_vectors.rs``).

The real ``check_joins`` and ``_welcome_waiting`` run on a stand-in engine
whose store, relay, secret forgetting and events are recorded. Each case
seeds: the waiting Welcome's mark (none, recent, past the hop memory, or
not a number), the pending joins in order, and for each its invite's answer
at the relay (a metadata object with a status, one without, or a refusal by
code), when its invite was first seen closed (never, recently, at or past
the grace, or not a number) and its join's state when it is checked again;
its invite's expiry (past, at or before the grace, none, or no integer);
and the time by which a join must have been due for the check to end it
(none at a reconnect).
Each case keeps every call the engine made, in order, and whether it
raised, by the exception's type.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import asyncio
import random
import types
from typing import Any

from agentconnect.relay import RelayError
from agentconnect.runtime.engine import (
    HOP_MEMORY_SECS,
    JOIN_CLOSED_GRACE_SECS,
    WELCOME_WAITING,
    Engine,
)

FILE = "runtime-check-joins.json"

NOW = 1_740_000_000
ANSWERS = [
    {"status": "open"},
    {"status": "exhausted"},
    {"status": "revoked"},
    {"status": "expired"},
    {"status": "used"},
    {"status": 3},
    {},
    {"error": "invite_not_open"},
    {"error": "not_found"},
    {"error": "network"},
]
SEEN = [
    None,
    None,
    str(NOW - 5),
    str(NOW - JOIN_CLOSED_GRACE_SECS + 1),
    str(NOW - JOIN_CLOSED_GRACE_SECS),
    str(NOW - 3600),
]
EXPIRES = [
    None,
    None,
    "soon",
    True,
    NOW + 600,
    NOW - JOIN_CLOSED_GRACE_SECS + 1,
    NOW - JOIN_CLOSED_GRACE_SECS,
    NOW - JOIN_CLOSED_GRACE_SECS - 5,
]
STATES: list[list[str | None] | None] = [
    ["pending", None],
    ["pending", None],
    ["pending", None],
    ["pending", "Z3JvdXA"],
    ["joined", "Z3JvdXA"],
    ["failed", None],
    None,
]
WAITING = ["", "", "", str(NOW - 5), str(NOW - HOP_MEMORY_SECS), str(NOW - HOP_MEMORY_SECS + 1)]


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
        state = joins[invite_id]["state"]
        if state is None:
            return None
        return str(state[0]), None if state[1] is None else str(state[1])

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
        now=lambda: NOW,
        emit=emit,
        _forget_secret=forget_secret,
    )
    engine._welcome_waiting = types.MethodType(Engine._welcome_waiting, engine)
    engine._expire_join = types.MethodType(Engine._expire_join, engine)
    return engine


def _meta(expires: Any) -> dict[str, Any]:
    return {} if expires is None else {"expires_at": expires}


def _join(rng: random.Random, n: int) -> dict[str, Any]:
    return {
        "invite_id": f"inv-{n}",
        "meta": _meta(rng.choice(EXPIRES)),
        "answer": rng.choice(ANSWERS),
        "seen": rng.choice(SEEN) if rng.random() < 0.97 else "soon",
        "state": rng.choice(STATES),
    }


def _run(case: dict[str, Any]) -> dict[str, Any]:
    calls: list[list[Any]] = []
    raised, due = None, None
    try:
        due = asyncio.run(Engine.check_joins(_engine(case, calls), ends=case["ends"]))
    except Exception as e:  # whatever the Python raises, by its type
        raised = type(e).__name__
    return {**case, "calls": calls, "raised": raised, "due": due}


def _scripted() -> list[dict[str, Any]]:
    """One case for each path, by name."""

    def join(
        answer: dict[str, Any], seen: str | None, state: list[Any] | None, expires: Any = None
    ) -> dict[str, Any]:
        return {
            "invite_id": "inv-0",
            "meta": _meta(expires),
            "answer": answer,
            "seen": seen,
            "state": state,
        }

    pending = ["pending", None]
    late = str(NOW - JOIN_CLOSED_GRACE_SECS)
    lapsed = NOW - JOIN_CLOSED_GRACE_SECS
    cases = [
        ("no_joins", "", []),
        ("open_left_alone", "", [join({"status": "open"}, None, pending)]),
        ("first_sight_recorded", "", [join({"status": "exhausted"}, None, pending)]),
        ("inside_the_grace", "", [join({"status": "revoked"}, str(NOW - 59), pending)]),
        ("past_the_grace_fails", "", [join({"status": "expired"}, late, pending)]),
        ("refused_not_open_reads_revoked", "", [join({"error": "invite_not_open"}, late, pending)]),
        ("another_refusal_skips", "", [join({"error": "network"}, late, pending)]),
        ("no_answer_never_seen_closed", "", [join({"error": "network"}, None, pending)]),
        ("welcome_came_meanwhile", "", [join({"status": "revoked"}, late, ["pending", "Z3JvdXA"])]),
        ("join_over_meanwhile", "", [join({"status": "revoked"}, late, ["joined", "Z3JvdXA"])]),
        (
            "welcome_waiting_checks_nothing",
            str(NOW - 5),
            [join({"status": "revoked"}, late, pending)],
        ),
        (
            "old_waiting_mark_checks",
            str(NOW - HOP_MEMORY_SECS),
            [join({"status": "revoked"}, late, pending)],
        ),
        ("waiting_mark_not_a_number", "soon", [join({"status": "revoked"}, late, pending)]),
        ("seen_not_a_number", "", [join({"status": "revoked"}, "soon", pending)]),
        ("open_due_at_its_expiry", "", [join({"status": "open"}, None, pending, NOW + 600)]),
        ("past_its_expiry", "", [join({"status": "expired"}, late, pending, lapsed)]),
        (
            "past_its_expiry_and_over",
            "",
            [join({"status": "expired"}, late, ["joined", "Z3JvdXA"], lapsed)],
        ),
    ]
    at_connect = [
        ("past_the_grace_at_a_connect", "", [join({"status": "expired"}, late, pending)]),
        ("past_its_expiry_at_a_connect", "", [join({"status": "expired"}, late, pending, lapsed)]),
    ]
    # The grace ended only after the frames handled had arrived.
    earlier = [
        ("past_the_grace_since", "", [join({"status": "revoked"}, late, pending)]),
        ("past_its_expiry_since", "", [join({"status": "expired"}, late, pending, lapsed)]),
    ]
    return [
        _run({"name": name, "waiting": waiting, "ends": ends, "joins": joins})
        for ends, group in ((NOW, cases), (None, at_connect), (NOW - 1, earlier))
        for name, waiting, joins in group
    ]


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 4771)  # noqa: S311 - test vectors, not secrets
    drawn = []
    for i in range(150):
        case = {
            "name": f"drawn_{i}",
            "waiting": rng.choice(WAITING) if rng.random() < 0.98 else "soon",
            "joins": [_join(rng, n) for n in range(rng.randint(0, 4))],
            "ends": (None, NOW, NOW, NOW - 3)[i % 4],
        }
        drawn.append(_run(case))
    return {
        "about": (
            "The Python engine's reconnect check of pending joins (Engine.check_joins, "
            "SPEC 4.3), on a stand-in engine: the waiting Welcome's mark, each pending join's "
            "invite's expiry and answer at the relay, when it was first seen closed and its "
            "state when checked again, and the time by which a join must have been due for the "
            "check to end it (none at a reconnect); every call the engine made, in "
            "order, what it raised and when it is due again. The "
            f"clock is {NOW}; the grace is {JOIN_CLOSED_GRACE_SECS} s."
        ),
        "now": NOW,
        "cases": _scripted() + drawn,
    }
