"""Vectors of the runtime-joined-out-of-sync.json file: the group of a
Welcome the core joined but whose bookkeeping failed, recorded as the Python
engine records it (``Engine._joined_out_of_sync``), for the node's
``Node::joined_out_of_sync`` (``runtime/src/node/joined.rs``).

``cases``: on a copy of the data-directory fixture, every combination of:
the store holding the joined group's row or not; the group being one the
core holds (the fixture's own group, whose metadata and epoch the core
reads) or one it doesn't (its metadata can't be read, its epoch reads 0);
and the join's invite, pending, or none (a knock's Welcome). For each: the
group's row after (the columns the record writes), the joins after, the
events raised, and the secrets deleted once the transaction committed.
The configured default adapter is ``none``, as the node's test config has it.
"""

import asyncio
import base64
import hashlib
import json
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.runtime.engine import Engine
from agentconnect.store import Store

FILE = "runtime-joined-out-of-sync.json"

UNKNOWN = "bm90LWhlbGQtYnktdGhlLXN0b3Jl"  # a group the core doesn't hold
INVITE = "inv-1"


class _Core:
    """The node's core over the fixture: it holds the fixture's group only,
    and refuses any other as the core does (``AgentConnectError``)."""

    def __init__(self, gen: Any) -> None:
        fixture = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
        self.group = fixture["group_id"]
        self.meta_ = {"name": fixture["name"], "purpose": fixture["purpose"]}
        self.epoch_ = int(fixture["epoch"])

    def meta(self, gid: bytes) -> bytes:
        if _b64(gid) != self.group:
            raise ac.AgentConnectError("unknown group")
        return json.dumps(self.meta_).encode()

    def epoch(self, gid: bytes) -> int:
        if _b64(gid) != self.group:
            raise ac.AgentConnectError("unknown group")
        return self.epoch_


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _case(gen: Any, core: _Core, held: bool, known: bool, invite: bool) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    now = gen.START + 90_000
    group_id = core.group if known else UNKNOWN
    seed: list[list[Any]] = []
    if not held:
        seed.append(["DELETE FROM groups WHERE group_id = ?", [group_id]])
    elif not known:
        seed.append(
            [
                "INSERT INTO groups (group_id, name, purpose, policy, adapter, status, "
                "created_at, last_own_commit_at) VALUES (?, 'Old', 'Old', '{}', 'a2a', "
                "'active', 0, 0)",
                [group_id],
            ]
        )
    if invite:
        seed.append(
            [
                "INSERT INTO joins (invite_id, meta, display_name, created_at) "
                "VALUES (?, '{}', 'Bob', 0)",
                [INVITE],
            ]
        )
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            events: list[dict[str, Any]] = []
            deleted: list[str] = []
            engine = types.SimpleNamespace(
                store=store,
                client=core,
                config=types.SimpleNamespace(default_adapter="none"),
                keystore=types.SimpleNamespace(delete=deleted.append),
                now=lambda: now,
                _after=[],
                _refresh=lambda _g: None,
            )

            async def emit(group_id: str | None, kind: str, **data: Any) -> None:
                data.pop("cause", None)
                events.append({"group_id": group_id, "kind": kind, "data": data})

            engine.emit = emit
            for name in (
                "_joined_out_of_sync",
                "mark_out_of_sync",
                "_core_epoch",
                "_defer",
                "_forget_secret",
            ):
                setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
            with store.tx():
                asyncio.run(engine._joined_out_of_sync(group_id, INVITE if invite else None))
            # `_apply`'s deferred actions, once it committed.
            for action in engine._after:
                action()
            row = store._db.execute(
                "SELECT name, purpose, status, out_of_sync, out_of_sync_reason, epoch, adapter "
                "FROM groups WHERE group_id = ?",
                (group_id,),
            ).fetchall()
            joins = store._db.execute(
                "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id"
            ).fetchall()
            return {
                "held": held,
                "known": known,
                "invite": INVITE if invite else None,
                "group_id": group_id,
                "seed_sql": seed,
                "group": [list(r) for r in row],
                "joins": [list(r) for r in joins],
                "events": events,
                "secrets_deleted": deleted,
            }
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    core = _Core(gen)
    return {
        "about": (
            "The group of a Welcome the core joined but whose bookkeeping failed, as the "
            "Python engine records it (Engine._joined_out_of_sync), on a copy of "
            "testdata/data-dir/daemon.sqlite3: the store holding the group's row or not, the "
            "core holding the group (the fixture's, its metadata and epoch read) or not, and "
            "the join's invite pending or none. For each: the group's row after, the joins, "
            "the events, and the secrets deleted once the transaction committed."
        ),
        "cases": [
            _case(gen, core, held, known, invite)
            for held in (False, True)
            for known in (True, False)
            for invite in (True, False)
        ],
    }
