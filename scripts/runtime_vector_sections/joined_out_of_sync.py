"""Vectors of the runtime-joined-out-of-sync.json file: the group of a
Welcome the core joined but whose bookkeeping failed, recorded as the Python
engine records it (``Engine._joined_out_of_sync``), for the node's
``Node::joined_out_of_sync`` (``runtime/src/node/joined.rs``).

The Python runtime runs on a copy of the data-directory fixture, both its
databases, so the core is the real one: it holds the fixture's group (its
metadata, epoch, policy and members are read from it) and no other.

``cases``: every combination of: the store holding the joined group's row
or not (when not, its creator's kv and its floor row are gone too, as for a
group the store never knew); the group being the fixture's, which the core
holds, or one it doesn't; and the join's invite, pending with its secret in
the keystore, or none (a knock's Welcome). For each: the group's row after
(the columns the record writes), its creator's kv, its floor row, the
joins, the events raised, and whether the join's secret is still kept.
"""

import asyncio
import hashlib
import json
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime

FILE = "runtime-joined-out-of-sync.json"

DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
UNKNOWN = "bm90LWhlbGQtYnktdGhlLXN0b3Jl"  # a group the core doesn't hold
INVITE = "inv-1"


def _seed(group_id: str, held: bool, known: bool, invite: bool) -> list[list[Any]]:
    seed: list[list[Any]] = []
    if not held:
        seed += [
            ["DELETE FROM groups WHERE group_id = ?", [group_id]],
            ["DELETE FROM kv WHERE key = ?", [f"group_creator/{group_id}"]],
            ["DELETE FROM floor_state WHERE group_id = ?", [group_id]],
        ]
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
    return seed


def _rows(store: Any, sql: str, *params: Any) -> list[list[Any]]:
    return [list(r) for r in store._all(sql, *params)]


async def _run(gen: Any, group_id: str, seed: list[list[Any]], invite: bool) -> dict[str, Any]:
    fixture = Path(gen.ROOT) / "testdata" / "data-dir"
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        data.mkdir()
        for name in ("daemon.sqlite3", "mls.sqlite3"):
            shutil.copyfile(fixture / name, data / name)
        keystore = FileKeystore(data / "keys")
        keystore.put("db_key", hashlib.sha256(DB_KEY_LABEL).digest())
        if invite:
            keystore.put(f"join/{INVITE}", b"https://relay.example.org/i/x")
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=Path(d) / "s.sock",
        )
        runtime = Runtime(
            config,
            clock=FakeClock(datetime.fromtimestamp(gen.START + 90_000, UTC)),
            keystore=keystore,
            options=Options(testing=Seeded(gen.SEED)),
            serve_api=False,
        )
        async with runtime as rt:
            engine = rt._engine
            store = engine.store
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            before = store._all("SELECT COALESCE(MAX(seq), 0) FROM events")[0][0]
            with store.tx():
                await engine._joined_out_of_sync(group_id, INVITE if invite else None)
            return {
                "group": _rows(
                    store,
                    "SELECT name, purpose, status, out_of_sync, out_of_sync_reason, epoch, "
                    "adapter FROM groups WHERE group_id = ?",
                    group_id,
                ),
                "creator": _rows(
                    store, "SELECT value FROM kv WHERE key = ?", f"group_creator/{group_id}"
                ),
                "floor": _rows(
                    store, "SELECT holder, state FROM floor_state WHERE group_id = ?", group_id
                ),
                "joins": _rows(
                    store, "SELECT invite_id, status, group_id FROM joins ORDER BY invite_id"
                ),
                "events": _rows(
                    store,
                    "SELECT group_id, type, data FROM events WHERE seq > ? ORDER BY seq",
                    before,
                ),
                "secret_kept": keystore.get(f"join/{INVITE}") is not None,
            }


def vectors(gen: Any) -> dict[str, Any]:
    fixture = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
    cases = []
    for held in (False, True):
        for known in (True, False):
            for invite in (True, False):
                group_id = fixture["group_id"] if known else UNKNOWN
                seed = _seed(group_id, held, known, invite)
                after = asyncio.run(_run(gen, group_id, seed, invite))
                cases.append(
                    {
                        "held": held,
                        "known": known,
                        "invite": INVITE if invite else None,
                        "group_id": group_id,
                        "seed_sql": seed,
                        **after,
                    }
                )
    return {
        "about": (
            "The group of a Welcome the core joined but whose bookkeeping failed, as the "
            "Python engine records it (Engine._joined_out_of_sync), run on a copy of "
            "testdata/data-dir/ (both databases, so the core is the real one): the store "
            "holding the group's row or not, the core holding the group or not, and the "
            "join's invite pending or none. For each: the group's row after, its creator's "
            "kv, its floor row, the joins, the events, and whether the join's secret is kept."
        ),
        "cases": cases,
    }
