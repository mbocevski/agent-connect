"""Vectors of the runtime-gated.json file: SPEC 10.4's gate on deliveries as
the Python engine decides it (``Engine._gated``), for ``runtime/src/gated.rs``
(``runtime/tests/gated_vectors.rs``).

``cases``: seeded groups on a copy of the data-directory fixture: active or
gone, hidden from the agent, the restricted tier's (visible to its agent or
not yet), with a stored ``require_verified`` of any JSON value, and members
verified or not. For each, what the core's policy answers (its
``require_verified``, or that it can't be read), the group's trust state, and
whether its deliveries wait. A group with no row, and no group, too.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import base64
import hashlib
import json
import random
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any, cast

import agentconnect_core as ac
from agentconnect.runtime.engine import Engine
from agentconnect.runtime.groups import GroupService
from agentconnect.store import Store

FILE = "runtime-gated.json"

DAY = 86_400
ME = "ac:v0:me"
REQUIRED = [None, True, False, 1, 0, "yes", "", [], [0], {}, {"a": 1}]


def _gid(n: int) -> str:
    return base64.urlsafe_b64encode(bytes([n]) * 16).rstrip(b"=").decode()


def _case(gen: Any, rng: random.Random) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 90_000
            seed: list[list[Any]] = []
            core: dict[str, Any] = {}
            groups = [_gid(n) for n in range(1, rng.randint(2, 6))]
            for g in groups:
                required = rng.choice(REQUIRED)
                policy = {} if required is None else {"require_verified": required}
                seed.append(
                    [
                        "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, "
                        "created_at, last_own_commit_at, hidden, tier) "
                        "VALUES (?, 'g', '', ?, 'none', ?, ?, ?, ?, ?)",
                        [
                            g,
                            json.dumps(policy),
                            rng.choice(["active", "active", "left"]),
                            now - DAY,
                            now - DAY,
                            int(rng.random() < 0.25),
                            int(rng.random() < 0.25),
                        ],
                    ]
                )
                for k in range(rng.randint(0, 3)):
                    identity = ME if k == 0 and rng.random() < 0.5 else f"ac:v0:member-{k}"
                    seed.append(
                        [
                            "INSERT OR IGNORE INTO members (group_id, identity, verified) "
                            "VALUES (?, ?, ?)",
                            [g, identity, int(rng.random() < 0.6)],
                        ]
                    )
                core[g] = rng.choice([True, False, False, "error"])
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored

            def policy(gid: bytes) -> str:
                answer = core[base64.urlsafe_b64encode(gid).rstrip(b"=").decode()]
                if answer == "error":
                    raise ac.CoreError("unreadable")
                return json.dumps({"require_verified": answer})

            engine = types.SimpleNamespace(
                store=store, me=ME, client=types.SimpleNamespace(policy=policy)
            )
            engine.groups = types.SimpleNamespace(_engine=engine)
            for name in ("trust_state", "_live_auto"):
                setattr(
                    engine.groups,
                    name,
                    types.MethodType(getattr(GroupService, name), engine.groups),
                )
            for name in ("_gated", "_trust_state", "hidden_from_agent", "visible_to_restricted"):
                setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
            e = cast("Any", engine)
            answers = [
                {
                    "group_id": g,
                    "core": core.get(g, "unasked") if g is not None else "unasked",
                    "trust_state": None if g is None else e._trust_state(g),
                    "gated": e._gated(g),
                }
                for g in [*groups, _gid(99), None]
            ]
            return {"seed_sql": seed, "answers": answers}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8607)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "SPEC 10.4's gate on deliveries as the Python engine decides it (Engine._gated), "
            "on a copy of testdata/data-dir/daemon.sqlite3 with seeded groups (active or gone, "
            "hidden, the tier's, require_verified of any JSON value) and members: for each "
            "group, the core's policy answer (or that it can't be read), its trust state, and "
            "whether its deliveries wait."
        ),
        "cases": [_case(gen, rng) for _ in range(40)],
    }
