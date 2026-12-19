"""Vectors of the runtime-group-refusals.json file: what the relay's refusal
of a group's send or registration does to the group, as a real Python
engine records it (``Engine.on_group_refused``,
``Engine.on_group_create_refused`` and ``Engine.mark_out_of_sync``), for
the node's (``runtime/src/node/refusals/tests.rs``).

Each case opens the Python runtime, with no relay, on its own copy of the
data-directory fixture (``testdata/data-dir``), on the fake clock's start
and the fixture's seed (``testdata/data-dir.json``), sets the group up as
the case says, and makes its calls in order. It records the group's row
(status, out-of-sync mark and reason), the events written (group, type,
data, time, and ``<id>`` for an event with an id: the Python draws ids from
the OS), and the rules' relay-quota mark. The Rust node replays
each case on the same fixture, seed and clock.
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
from agentconnect.runtime.evaluation import RELAY_QUOTA_KEY

FILE = "runtime-group-refusals.json"

DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
RULE = "rule-1"


def _cases(group: str) -> list[dict[str, Any]]:
    def refused(code: str, group_id: str = group) -> dict[str, Any]:
        return {"call": "on_group_refused", "group": group_id, "code": code}

    def create_refused(code: str, group_id: str = group) -> dict[str, Any]:
        return {"call": "on_group_create_refused", "group": group_id, "code": code}

    return [
        {"name": "unknown_group", "calls": [refused("unknown_group")]},
        {"name": "not_member", "calls": [refused("not_member")]},
        {"name": "not_member twice", "calls": [refused("not_member"), refused("not_member")]},
        {"name": "another code", "calls": [refused("forbidden")]},
        {"name": "no such group", "calls": [refused("unknown_group", "AAAAAAAAAAAAAAAAAAAAAA")]},
        {"name": "group left", "setup": "left", "calls": [refused("unknown_group")]},
        {
            "name": "already out of sync",
            "setup": "out_of_sync",
            "calls": [refused("unknown_group"), refused("not_member")],
        },
        {"name": "not created, quota", "calls": [create_refused("quota_exceeded")]},
        {"name": "not created, other", "calls": [create_refused("forbidden")]},
        {
            "name": "not created, quota, a rule's knock",
            "setup": "rule_knock",
            "calls": [create_refused("quota_exceeded")],
        },
        {
            "name": "not created, other code, a rule's knock",
            "setup": "rule_knock",
            "calls": [create_refused("forbidden")],
        },
        {
            "name": "not created when already out of sync",
            "setup": "out_of_sync",
            "calls": [create_refused("quota_exceeded")],
        },
        {
            "name": "not created, no such group",
            "calls": [create_refused("quota_exceeded", "AAAAAAAAAAAAAAAAAAAAAA")],
        },
        {
            "name": "marked directly",
            "calls": [
                {
                    "call": "mark_out_of_sync",
                    "group": group,
                    "reason": "commit_lost",
                    "cause": "outbox/7",
                    "data": {"epoch": 3},
                }
            ],
        },
    ]


def _setup(store: Any, group: str, setup: str | None, start: int) -> None:
    if setup == "left":
        store.update_group(group, status="left")
    elif setup == "out_of_sync":
        store.update_group(group, out_of_sync=True, out_of_sync_reason="earlier")
    elif setup == "rule_knock":
        store._db.execute(
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, "
            "identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, group_id, rule) "
            "VALUES ('kr-1', 'k-1', 'door-1', 'directory.example.org', 'n', 'ac:v0:knocker', "
            "'KnockerMailbox________', 'kp', ?, ?, ?, 'approved', ?, ?)",
            [start, start + 3600, start, group, RULE],
        )


async def _run(fixture: Path, seed: int, start: int, group: str, case: dict[str, Any]) -> Any:
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        data.mkdir()
        for name in ("daemon.sqlite3", "mls.sqlite3"):
            shutil.copyfile(fixture / name, data / name)
        keystore = FileKeystore(data / "keys")
        keystore.put("db_key", hashlib.sha256(DB_KEY_LABEL).digest())
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=Path(d) / "s.sock",
        )
        runtime = Runtime(
            config,
            clock=FakeClock(datetime.fromtimestamp(start, UTC)),
            keystore=keystore,
            options=Options(testing=Seeded(seed)),
            serve_api=False,
        )
        async with runtime as rt:
            engine = rt._engine
            store = engine.store
            _setup(store, group, case.get("setup"), start)
            before = store._all("SELECT COALESCE(MAX(seq), 0) FROM events")[0][0]
            for call in case["calls"]:
                if call["call"] == "on_group_refused":
                    await engine.on_group_refused(call["group"], call["code"])
                elif call["call"] == "on_group_create_refused":
                    await engine.on_group_create_refused(call["group"], call["code"])
                else:
                    await engine.mark_out_of_sync(
                        call["group"], call["reason"], cause=call["cause"], **call["data"]
                    )
            row = store._one(
                "SELECT status, out_of_sync, out_of_sync_reason FROM groups WHERE group_id = ?",
                group,
            )
            events = [
                # An event's id is drawn from the OS: only that there is
                # one is recorded.
                [g, kind, json.loads(body), at, None if event_id is None else "<id>"]
                for g, kind, body, at, event_id in store._all(
                    "SELECT group_id, type, data, at, event_id FROM events WHERE seq > ? "
                    "ORDER BY seq",
                    before,
                )
            ]
            return {
                "group": None if row is None else list(row),
                "events": events,
                "relay_quota_until": store.kv_get(RELAY_QUOTA_KEY),
            }


def vectors(gen: Any) -> dict[str, Any]:
    fixture = Path(gen.ROOT) / "testdata" / "data-dir"
    expected = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
    group, seed = expected["group_id"], expected["seed"]
    cases = _cases(group)
    for case in cases:
        case["recorded"] = asyncio.run(_run(fixture, seed, gen.START, group, case))
    return {
        "about": "what the relay's refusal of a group's send or registration does to it",
        "group": group,
        "seed": seed,
        "start": gen.START,
        "rule": RULE,
        "cases": cases,
    }
