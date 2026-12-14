"""Vectors of the runtime-safety-read.json file: a group's safety settings as
the Python engine answers them (``GET /v0/groups/{gid}/safety``) for the human
(``Engine.safety_settings``) and the agent (``AgentApi.safety``), for
``safety`` (``runtime/tests/safety_read_vectors.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: groups
active or gone, hidden from the agent or the restricted tier's, some with
stored overrides (written by ``SafetyPolicy.update``, so they are the
overrides the Python keeps); for each group, what the human reads and what
the agent reads, or the refusal each gets.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import asyncio
import hashlib
import random
import shutil
import tempfile
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from agentconnect.clock import FakeClock
from agentconnect.policy import SafetyPolicy, Settings
from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.engine import DaemonError, Engine
from agentconnect.store import Store

FILE = "runtime-safety-read.json"

DAY = 86_400
GROUPS = ["gA", "gB", "gC", "gD", "gE"]
CHANGES: list[dict[str, Any]] = [
    {"max_message_bytes": 4096},
    {"transcript": True, "transcript_retention_days": 7},
    {"require_approval": "both"},
    {"allow_files": False, "max_held_per_group": 3},
    {"violation_threshold": 2, "violation_window_secs": 120},
]


class _Engine:
    """The engine's safety read and what it reads, over a real store; the
    rest stands in."""

    safety_settings: Callable[..., Any]

    def __init__(self, store: Store) -> None:
        self.store = store
        self.safety = SafetyPolicy(Settings(), store, FakeClock())
        for name in (
            "safety_settings",
            "_group_or_raise",
            "hidden_from_agent",
            "visible_to_restricted",
        ):
            setattr(self, name, types.MethodType(getattr(Engine, name), self))


def _answer(call: Callable[[], Any]) -> dict[str, Any]:
    try:
        return {"ok": call()}
    except DaemonError as e:
        return {"error": e.code, "message": str(e)}


def _case(gen: Any, rng: random.Random, scripted: bool) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 70_000
            group = (
                "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                "last_own_commit_at, hidden, tier) VALUES (?, ?, '', 'none', ?, ?, ?, ?, ?)"
            )
            if scripted:
                rows = [
                    ("gA", "active", 0, 0),
                    ("gB", "active", 1, 0),
                    ("gC", "active", 0, 1),
                    ("gD", "left", 0, 0),
                ]
            else:
                rows = [
                    (
                        g,
                        rng.choice(["active", "active", "active", "left"]),
                        int(rng.random() < 0.3),
                        int(rng.random() < 0.25),
                    )
                    for g in GROUPS[: rng.randint(1, len(GROUPS))]
                ]
            seed: list[list[Any]] = [
                [group, [g, g.lower(), status, now - DAY, now - DAY, hidden, tier]]
                for g, status, hidden, tier in rows
            ]
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            engine = _Engine(store)
            for g, *_ in rows:
                if scripted or rng.random() < 0.6:
                    for change in rng.sample(CHANGES, rng.randint(1, 3)):
                        engine.safety.update(g, change)
            seed += [
                ["INSERT INTO group_safety (group_id, settings) VALUES (?, ?)", list(r)]
                for r in store._db.execute(
                    "SELECT group_id, settings FROM group_safety ORDER BY group_id"
                ).fetchall()
            ]
            agent = AgentApi(cast("Engine", engine))
            asked = [g for g, *_ in rows] + ["gZ"]  # and one with no row
            return {
                "seed_sql": seed,
                "reads": [
                    {
                        "group_id": g,
                        "human": _answer(lambda g=g: engine.safety_settings(g)),
                        "agent": _answer(lambda g=g: asyncio.run(agent.safety(g))),
                    }
                    for g in asked
                ],
            }
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8341)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "A group's safety settings as the Python engine answers them, for the human "
            "(Engine.safety_settings) and the agent (AgentApi.safety), on a copy of "
            "testdata/data-dir/daemon.sqlite3 with seeded groups (active or gone, hidden, "
            "the tier's) and the overrides SafetyPolicy.update stores; each group's read by "
            "both callers, or the refusal each gets."
        ),
        "cases": [_case(gen, rng, False) for _ in range(20)] + [_case(gen, rng, True)],
    }
