"""Vectors of the runtime-adapter-send.json file: what an adapter's send
answers and records, as the Python engine does it (``Engine._outbound_for``
over ``adapter_send``), for the Rust node's adapter send
(``Node::adapter_send``, ``runtime/tests/adapter_send_vectors.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: groups
plain, hidden (an approved knock's), a restricted tier's (taken or not), and
one with no row; adapters plain and restricted. Each send names an adapter,
a group, and what the agent's queue answers it (queued or held, with the
message id it chose; message ids repeat, so a second send of one keeps the
first adapter); the answer, a receipt (its id, whether held, the hold's id)
or the refusal's code; and the ``sent_via`` rows after every send.
"""

import asyncio
import base64
import hashlib
import random
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any, cast

from agentconnect.runtime.engine import DaemonError, Engine
from agentconnect.store import Store

FILE = "runtime-adapter-send.json"

DAY = 86_400
ADAPTERS = {"a": False, "b": False, "r1": True}
# hidden, tier
GROUPS = {1: (0, 0), 2: (1, 0), 3: (0, 1), 4: (1, 1)}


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
            seed: list[list[Any]] = [
                [
                    "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, "
                    "created_at, last_own_commit_at, hidden, tier) "
                    "VALUES (?, 'g', '', '{}', 'none', 'active', ?, ?, ?, ?)",
                    [_gid(n), now - DAY, now - DAY, hidden, tier],
                ]
                for n, (hidden, tier) in GROUPS.items()
            ]
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            queued: list[tuple[str, str]] = []

            def queue_message(*_: Any, **__: Any) -> tuple[str, str]:
                return queued.pop(0)

            engine = types.SimpleNamespace(
                store=store,
                adapters={n: types.SimpleNamespace(restricted=r) for n, r in ADAPTERS.items()},
                now=lambda: now,
                queue_message=queue_message,
            )
            for name in (
                "_outbound_for",
                "adapter_send",
                "_hold_id",
                "hidden_from_agent",
                "visible_to_restricted",
            ):
                setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
            e = cast("Any", engine)
            sends = []
            for _ in range(8):
                adapter = rng.choice(list(ADAPTERS))
                # Mostly a group the adapter sees, so sends go out and repeat.
                seen = 3 if ADAPTERS[adapter] else 1
                group = _gid(rng.choice([seen, seen, seen, seen, 1, 2, 3, 4, 9]))
                msg_id = rng.choice(["m-0", "m-1", "m-2", "m-3"])
                status = rng.choice(["queued", "queued", "held"])
                queued[:] = [(msg_id, status)]
                send: dict[str, Any] = {
                    "adapter": adapter,
                    "restricted": ADAPTERS[adapter],
                    "group_id": group,
                    "msg_id": msg_id,
                    "status": status,
                }
                try:
                    receipt = asyncio.run(e._outbound_for(adapter)(group, {"text": "x"}))
                    send["receipt"] = {
                        "msg_id": str(receipt),
                        "held": receipt.held,
                        "hold_id": receipt.hold_id,
                    }
                except DaemonError as refused:
                    send["refused"] = refused.code
                send["sent_via"] = [
                    list(r)
                    for r in store._db.execute(
                        "SELECT group_id, msg_id, adapter, at FROM sent_via "
                        "ORDER BY group_id, msg_id"
                    ).fetchall()
                ]
                sends.append(send)
            return {"seed_sql": seed, "now": now, "sends": sends}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 9761)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "What an adapter's send answers and records, as the Python engine does it "
            "(Engine._outbound_for over adapter_send), on a copy of "
            "testdata/data-dir/daemon.sqlite3 seeded with a plain, a hidden, a restricted "
            "tier's and a hidden tier's group: for each send its adapter (restricted or not), "
            "group, the message id and status the agent's queue answered, the receipt or the "
            "refusal's code, and the sent_via rows after it."
        ),
        "cases": [_case(gen, rng) for _ in range(12)],
    }
