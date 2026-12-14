"""Vectors of the runtime-list-groups.json file: the groups list as the Python
engine answers it (``GET /v0/groups``) for the human (``Engine.list_groups``),
the agent (``AgentApi.list_groups``) and the restricted tier's agent
(``AgentApi(restricted=True).list_groups``), for ``list_groups``
(``runtime/tests/list_groups_vectors.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: groups hidden
from the agent, the restricted tier's (one of them hidden until its stranger
is in), out of sync, gone, with and without ``freshness``, and members; each
with the three callers' answers.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import asyncio
import hashlib
import json
import random
import shutil
import tempfile
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.engine import Engine
from agentconnect.runtime.freshness import FreshnessService
from agentconnect.store import Store

FILE = "runtime-list-groups.json"

DAY = 86_400
GROUPS = ["gA", "gB", "gC", "gD", "gE", "gF"]


class _Engine:
    """The engine's groups list and what it reads, over a real store; the
    rest stands in."""

    list_groups: Callable[..., Any]

    def __init__(self, store: Store, at: int) -> None:
        self.store = store
        self.clock = types.SimpleNamespace(unix_millis=lambda: at * 1000)
        self.me = "ac:v0:me"
        self.instance = types.SimpleNamespace(instance_id_hex="00" * 16)
        self.options = types.SimpleNamespace(backoff_rng=random.Random(0))  # noqa: S311
        for name in ("list_groups", "hidden_from_agent", "visible_to_restricted"):
            setattr(self, name, types.MethodType(getattr(Engine, name), self))
        self.freshness = FreshnessService(self)  # ty: ignore[invalid-argument-type]


def _seed(rng: random.Random, now: int, scripted: bool) -> list[list[Any]]:
    """The rows a case starts from, as SQL with its parameters (Rust runs the
    same statements)."""
    group = (
        "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, out_of_sync, "
        "epoch, created_at, last_own_commit_at, hidden, tier) "
        "VALUES (?, ?, '', ?, 'none', ?, ?, ?, ?, ?, ?, ?)"
    )
    member = "INSERT INTO members (group_id, identity) VALUES (?, ?)"
    if scripted:
        rows = [
            ("gA", "active", 0, 0, 0, {}),
            ("gB", "active", 0, 1, 0, {}),  # an approved knock's, before the knocker is in
            ("gC", "active", 1, 0, 1, {}),  # the restricted tier's
            ("gD", "active", 0, 1, 1, {}),  # the tier's, its stranger not in yet
            ("gE", "left", 1, 0, 0, {"freshness": {"interval": 60, "identities": 1}}),
            ("gF", "active", 0, 0, 0, {"freshness": {"interval": 60, "identities": 1}}),
        ]
    else:
        rows = [
            (
                g,
                rng.choice(["active", "active", "active", "left", "removed"]),
                int(rng.random() < 0.3),
                int(rng.random() < 0.3),
                int(rng.random() < 0.3),
                {"freshness": {"interval": 60, "identities": rng.randint(1, 3)}}
                if rng.random() < 0.3
                else {},
            )
            for g in GROUPS[: rng.randint(1, len(GROUPS))]
        ]
    out: list[list[Any]] = []
    for n, (g, status, out_of_sync, hidden, tier, policy) in enumerate(rows):
        out.append(
            [
                group,
                [
                    g,
                    g.lower(),
                    json.dumps(policy),
                    status,
                    out_of_sync,
                    rng.randint(0, 9),
                    now - DAY + n,
                    now - DAY,
                    hidden,
                    tier,
                ],
            ]
        )
        for k in range(rng.randint(0, 3)):
            out.append([member, [g, f"ac:v0:member-{k}"]])
    return out


def _case(gen: Any, rng: random.Random, scripted: bool) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 60_000
            seed = _seed(rng, now, scripted)
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            engine = _Engine(store, now)
            human = {"groups": engine.list_groups()}
            agent = asyncio.run(AgentApi(engine).list_groups())  # ty: ignore[invalid-argument-type]
            restricted = asyncio.run(
                AgentApi(engine, restricted=True).list_groups()  # ty: ignore[invalid-argument-type]
            )
            return {
                "seed_sql": seed,
                "now": now,
                "human": human,
                "agent": agent,
                "restricted": restricted,
            }
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8231)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The groups list as the Python engine answers it, for the human "
            "(Engine.list_groups), the agent (AgentApi.list_groups) and the restricted tier's "
            "agent, on a copy of testdata/data-dir/daemon.sqlite3 with seeded groups (hidden, "
            "the tier's, out of sync, gone, with and without freshness) and members."
        ),
        "cases": [_case(gen, rng, False) for _ in range(30)] + [_case(gen, rng, True)],
    }
