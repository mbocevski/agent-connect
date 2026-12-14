"""Vectors of the runtime-safety-update.json file: the human's changes to a
group's safety settings (``POST /v0/groups/{gid}/safety``,
``ApiServer._set_safety`` and ``Engine.update_safety``) as the Python
answers them, for the node's route (``runtime/src/node/api/safety.rs``).

``steps``: one run, on a copy of the data-directory fixture with an active
group and a group that is gone: each call's group and body, its answer (or
its refusal's status, code and message) and the ``group_safety`` rows after
it.
"""

import asyncio
import hashlib
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any

from agentconnect.clock import FakeClock
from agentconnect.policy import SafetyPolicy, Settings
from agentconnect.runtime.api import ApiServer
from agentconnect.runtime.engine import Engine
from agentconnect.runtime.errors import error_reply
from agentconnect.store import Store

FILE = "runtime-safety-update.json"

DAY = 86_400
ALICE = "ac:v0:alice"

# (group, body), in the order they run.
STEPS: list[tuple[str, dict[str, Any]]] = [
    ("gA", {"set": {"max_message_bytes": 4096, "require_approval": "inbound"}}),
    ("gA", {"set": {"sender_per_minute": 5}, "sender": ALICE}),
    ("gA", {"set": {"max_message_bytes": None}}),
    ("gA", {"set": {"no_such_setting": 1}}),
    ("gA", {"set": {"max_message_bytes": -1}}),
    ("gA", {"set": {"approval_ttl_secs": True}}),
    ("gA", {"set": {"require_approval": "both"}, "sender": ALICE}),
    ("gA", {"set": ["max_message_bytes"]}),
    ("gA", {"set": None}),
    ("gA", {}),
    ("gA", {"set": {"transcript": True}, "sender": 5}),
    ("gA", {"set": {"transcript": True}, "sender": None}),
    ("gZ", {"set": {"transcript": True}}),
    ("gL", {"set": {"transcript": True}}),
    ("gA", {"set": {"sender_per_minute": None}, "sender": ALICE}),
    ("gA", {"set": {"require_approval": None, "transcript": None}}),
]


def _engine(store: Store) -> Any:
    """The engine's route and what it reads, over a real store and the real
    SafetyPolicy defaults."""
    engine = types.SimpleNamespace(store=store, safety=SafetyPolicy(Settings(), store, FakeClock()))
    for name in ("_group_or_raise", "safety_settings", "update_safety"):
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


def _state(store: Store) -> list[list[Any]]:
    db = store._db  # the vectors read the rows as stored
    return [
        list(r) for r in db.execute("SELECT group_id, settings FROM group_safety ORDER BY group_id")
    ]


def vectors(gen: Any) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 90_000
            group = (
                "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                "last_own_commit_at) VALUES (?, ?, '', 'none', ?, ?, ?)"
            )
            seed: list[list[Any]] = [
                [group, [g, g.lower(), status, now - DAY, now - DAY]]
                for g, status in (("gA", "active"), ("gL", "left"))
            ]
            with store.tx():
                for sql, params in seed:
                    db = store._db  # the vectors write the rows as stored
                    db.execute(sql, params)
            server = types.SimpleNamespace(daemon=_engine(store))
            steps = []
            for gid, body in STEPS:
                p = {"gid": gid}
                answer = _answer(ApiServer._set_safety(server, p, body))  # ty: ignore[invalid-argument-type]
                steps.append(
                    {
                        "group_id": gid,
                        "body": body,
                        "answer": answer,
                        "state": _state(store),
                    }
                )
            return {
                "about": (
                    "The human's changes to a group's safety settings (ApiServer._set_safety, "
                    "Engine.update_safety) as the Python answers them, one after another on a "
                    "copy of testdata/data-dir/daemon.sqlite3 with an active and a gone group; "
                    "each call's answer or refusal and the group_safety rows after it."
                ),
                "seed_sql": seed,
                "steps": steps,
            }
        finally:
            store.close()
