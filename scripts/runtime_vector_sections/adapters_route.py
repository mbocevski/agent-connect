"""Vectors of the runtime-adapters-route.json file: the human's choice of the
adapters a group delivers to (``PUT /v0/groups/{gid}/adapters``,
``ApiServer._set_adapters`` and ``Engine.set_adapters``, with the held check
that follows, ``Engine._check_held``) as the Python answers it, for the
node's route (``runtime/src/node/api/adapters.rs``).

``runs``: each on a copy of the data-directory fixture with an active group,
one hidden from the agent, a restricted tier's group and a group that is
gone, over a runtime with the adapters ``a2a`` and ``webhook`` and
``tier-webhook``, a restricted tier's endpoint, in that order. The first
run's config lists ``a2a``; the second's lists only ``gone``, an adapter
the runtime doesn't run, so a group that follows the config is held. Each
step has its group and body, its answer (or its refusal's status, code and
message) and the stored state after it: the groups' pinned adapters, the
held groups (``delivery/unavailable``) and the held check's events, with
whether the agent and the restricted tier's agent may see each.
"""

import asyncio
import hashlib
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any

from agentconnect.runtime.api import ApiServer
from agentconnect.runtime.engine import Engine
from agentconnect.runtime.errors import error_reply
from agentconnect.store import Store

FILE = "runtime-adapters-route.json"

DAY = 86_400
HELD_KEY = "delivery/unavailable"
ADAPTERS = {"a2a": False, "webhook": False, "tier-webhook": True}

# (group, body), in the order they run, per run.
CHOICES: list[tuple[str, dict[str, Any]]] = [
    ("gA", {"adapters": ["webhook", "a2a"]}),
    ("gA", {"adapters": ["webhook", "a2a"]}),
    ("gA", {"adapters": None}),
    ("gA", {"adapters": []}),
    ("gA", {"adapters": ["a2a", 1]}),
    ("gA", {"adapters": ["sse", 1]}),
    ("gA", {"adapters": [None]}),
    ("gA", {"adapters": ["sse"]}),
    ("gA", {"adapters": [""]}),
    ("gA", {"adapters": ["a2a", "webhook", "a2a"]}),
    ("gA", {"adapters": ["webhook", "sse", "webhook"]}),
    ("gA", {"adapters": ["tier-webhook"]}),
    ("gA", {"adapters": ["a2a", "tier-webhook", "sse"]}),
    ("gA", {"adapters": ["A2A"]}),
    ("gA", {}),
    ("gA", {"adapters": "a2a"}),
    ("gA", {"adapters": {"a2a": True}}),
    ("gA", {"adapters": 1}),
    ("gA", {"adapters": False}),
    ("gT", {"adapters": ["a2a"]}),
    ("gT", {"adapters": None}),
    ("gT", {"adapters": []}),
    ("gT", {}),
    ("gZ", {"adapters": ["a2a"]}),
    ("gZ", {"adapters": []}),
    ("gL", {"adapters": None}),
    ("gL", {"adapters": ["sse"]}),
    ("gH", {"adapters": ["a2a", "webhook"]}),
    ("gA", {"adapters": ["webhook"]}),
]
HELD: list[tuple[str, dict[str, Any]]] = [
    ("gA", {"adapters": None}),
    ("gA", {"adapters": None}),
    ("gH", {"adapters": None}),
    ("gA", {"adapters": ["webhook"]}),
    ("gA", {"adapters": ["webhook", "a2a"]}),
    ("gA", {"adapters": ["sse"]}),
    ("gT", {"adapters": None}),
    ("gA", {"adapters": None}),
    ("gH", {"adapters": ["a2a"]}),
]
RUNS: list[tuple[list[str], list[tuple[str, dict[str, Any]]]]] = [
    (["a2a"], CHOICES),
    (["gone"], HELD),
]


def _engine(store: Store, config: list[str], now: int) -> Any:
    """The engine's route and what it reads and records, over a real store;
    the adapters, the config and the clock stand in."""
    engine = types.SimpleNamespace(
        store=store,
        adapters={n: types.SimpleNamespace(restricted=r) for n, r in ADAPTERS.items()},
        config=types.SimpleNamespace(adapter_names=list(config)),
        now=lambda: now,
        _cause=None,
        _unregistered=set(),
        _notify_soon=lambda _events: None,
        _delivery_wake=asyncio.Event(),
        _event_wake=asyncio.Event(),
    )
    for name in (
        "_group_or_raise",
        "set_adapters",
        "adapter_names",
        "listed_adapters",
        "unavailable",
        "_check_held",
        "_flagged",
        "_record",
        "_event_id",
        "hidden_from_agent",
        "visible_to_restricted",
    ):
        setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
    return engine


def _answer(call: Any) -> dict[str, Any]:
    try:
        return {"ok": asyncio.run(call)}
    except Exception as e:  # a refusal is recorded; a bug (no reply) is raised
        reply = error_reply(e)
        if reply is None:
            raise
        status, code, message = reply
        return {"status": status, "code": code, "message": message}


def _state(store: Store) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored
    held = db.execute("SELECT value FROM kv WHERE key = ?", (HELD_KEY,)).fetchone()
    return {
        "adapters": [
            list(r)
            for r in db.execute(
                "SELECT group_id, adapters FROM groups "
                "WHERE group_id IN ('gA', 'gH', 'gT', 'gL') ORDER BY group_id"
            )
        ],
        "held": None if held is None else held[0],
        "events": [
            list(r)
            for r in db.execute(
                "SELECT group_id, type, data, at, event_id, agent_seq IS NOT NULL, "
                "restricted_seq IS NOT NULL FROM events "
                "WHERE type IN ('adapter_available', 'adapter_unavailable') ORDER BY seq"
            )
        ],
    }


def _run(gen: Any, config: list[str], steps: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START
            group = (
                "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                "last_own_commit_at, hidden, tier) VALUES (?, ?, '', 'none', ?, ?, ?, ?, ?)"
            )
            seed: list[list[Any]] = [
                [group, [g, g.lower(), status, now - DAY, now - DAY, hidden, tier]]
                for g, status, hidden, tier in (
                    ("gA", "active", 0, 0),
                    ("gH", "active", 1, 0),
                    ("gT", "active", 0, 1),
                    ("gL", "left", 0, 0),
                )
            ]
            with store.tx():
                for sql, params in seed:
                    db = store._db  # the vectors write the rows as stored
                    db.execute(sql, params)
            server = types.SimpleNamespace(daemon=_engine(store, config, now))
            out = []
            for gid, body in steps:
                answer = _answer(ApiServer._set_adapters(server, {"gid": gid}, body))  # ty: ignore[invalid-argument-type]
                out.append(
                    {"group_id": gid, "body": body, "answer": answer, "state": _state(store)}
                )
            return {"config": config, "now": now, "seed_sql": seed, "steps": out}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    return {
        "about": (
            "The human's choice of the adapters a group delivers to (ApiServer._set_adapters, "
            "Engine.set_adapters and the held check after it, Engine._check_held) as the "
            "Python answers it, one call after another on a copy of "
            "testdata/data-dir/daemon.sqlite3 with an active, a hidden, a restricted tier's "
            "and a gone group. The runtime has the adapters a2a, webhook and tier-webhook (a "
            "restricted tier's endpoint), in that order; each run's config lists its own. "
            "Each call's answer or refusal and, after it, the groups' pinned adapters, the "
            "held groups and the held check's events."
        ),
        "runs": [_run(gen, config, steps) for config, steps in RUNS],
    }
