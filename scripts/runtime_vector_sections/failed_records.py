"""Vectors of the runtime-failed-records.json file: what a message that
fails alone leaves in the store when a real Python engine records it
(``Engine._fail_message``, and ``Engine._fail_frame`` for a frame the core
never journalled), for the node's ``fail_message``
(``runtime/tests/failed_records_vectors.rs``).

Each case opens the Python runtime, with no relay, on its own copy of the
data-directory fixture (``testdata/data-dir``), on the fake clock's start and
the fixture's seed (``testdata/data-dir.json``), and runs a few failures in
order. It records each failure's answer, then the inbox and audit rows and
the events those failures wrote, and the violations counted. The Rust node
replays each case on the same fixture, seed and clock.

Only what both runtimes record is here. A commit whose group must be marked
out of sync, a Welcome the core joined, and a hop that trips the loop guard
still wait on the node, so they aren't cases.
"""

import asyncio
import base64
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

FILE = "runtime-failed-records.json"

DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
PREFIX = "f-"


def _b64(raw: bytes) -> str:
    """Base64url without padding, as the core encodes a plaintext."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _application(group: str, msg_id: str, sender: str, inner: dict[str, Any]) -> dict[str, Any]:
    plaintext = json.dumps(inner).encode()
    return {
        "env": {
            "v": 0,
            "kind": "application",
            "msg_id": msg_id,
            "sender": sender,
            "group_id": group,
            "epoch": 0,
            "ct": "Y3Q",
        },
        "event": {
            "type": "application",
            "sender": {"identity": "ac:v0:peer"},
            "plaintext": _b64(plaintext),
        },
    }


def _cases(group: str, mailbox: str) -> list[dict[str, Any]]:
    text = {"v": 1, "kind": "a2a.message", "body": {"text": "a body nobody reports"}}
    return [
        {
            "name": "checked",
            "failures": [{"path": "message", **_application(group, "f-1", "mbox-peer", text)}],
        },
        {
            "name": "checked_twice_in_a_window",
            "failures": [
                {"path": "message", **_application(group, "f-1", "mbox-peer", text)},
                {"path": "message", **_application(group, "f-1", "mbox-peer", text)},
                {"path": "message", **_application(group, "f-2", "mbox-peer", text)},
            ],
        },
        {
            "name": "unchecked_flood",
            "failures": [
                {
                    "path": "frame",
                    "env": {
                        "v": 0,
                        "kind": "application",
                        "msg_id": f"f-{i}",
                        "sender": "mbox-victim",
                        "group_id": group,
                        "epoch": 0,
                        "ct": "Y3Q",
                    },
                }
                for i in range(12)
            ],
        },
        {
            "name": "own_commit_confirmed",
            "failures": [
                {
                    "path": "message",
                    "env": {
                        "v": 0,
                        "kind": "proposal",
                        "msg_id": "f-own",
                        "sender": mailbox,
                        "group_id": group,
                        "epoch": 0,
                        "ct": "Y3Q",
                    },
                    "event": None,
                }
            ],
        },
        {
            "name": "no_group",
            "failures": [
                {
                    "path": "frame",
                    "env": {
                        "v": 0,
                        "kind": "join_request",
                        "msg_id": "f-join",
                        "sender": "mbox-peer",
                        "ct": "Y3Q",
                    },
                }
            ],
        },
        {
            "name": "welcome_waiting",
            "welcome_waiting": True,
            "failures": [
                {
                    "path": "message",
                    "env": {
                        "v": 0,
                        "kind": "welcome_wrapped",
                        "msg_id": "f-welcome",
                        "sender": "mbox-peer",
                        "ct": "Y3Q",
                    },
                    "event": None,
                }
            ],
        },
    ]


def _python_event(event: dict[str, Any] | None) -> dict[str, Any] | None:
    if event is None:
        return None
    return {**event, "plaintext": _unb64(event["plaintext"])}


async def _run(fixture: Path, seed: int, start: int, case: dict[str, Any]) -> dict[str, Any]:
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
            if case.get("welcome_waiting"):
                store.kv_set("welcome_waiting", str(start))
            before = store._all("SELECT COALESCE(MAX(seq), 0) FROM events")[0][0]
            answers = []
            for failure in case["failures"]:
                env = failure["env"]
                if failure["path"] == "message":
                    answers.append(
                        await engine._fail_message(
                            env, ValueError("x"), _python_event(failure.get("event"))
                        )
                    )
                else:
                    answers.append(
                        await engine._fail_frame({"t": "deliver", "env": env}, ValueError("x"))
                    )
            like = f"{PREFIX}%"
            inbox = [
                list(r)
                for r in store._all(
                    "SELECT sender, msg_id, group_id, state, received_at FROM inbox "
                    "WHERE msg_id LIKE ? ORDER BY seq",
                    like,
                )
            ]
            audit = [
                list(r)
                for r in store._all(
                    "SELECT group_id, direction, sender, msg_id, kind, size, decision, reason, at "
                    "FROM audit WHERE msg_id LIKE ? ORDER BY seq",
                    like,
                )
            ]
            events = [
                [g, kind, json.loads(data), at, event_id]
                for g, kind, data, at, event_id in store._all(
                    "SELECT group_id, type, data, at, event_id FROM events WHERE seq > ? "
                    "ORDER BY seq",
                    before,
                )
            ]
            now = engine.now()
            violations = {
                who: engine.safety.violations(group or "", who)
                for group, who in case.get("count", [])
            }
            return {
                "answers": answers,
                "inbox": inbox,
                "audit": audit,
                "events": events,
                "welcome_waiting": store.kv_get("welcome_waiting"),
                "violations": violations,
                "now": now,
            }


def vectors(gen: Any) -> dict[str, Any]:
    fixture = Path(gen.ROOT) / "testdata" / "data-dir"
    expected = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
    group, seed = expected["group_id"], expected["seed"]
    mailbox = _mailbox(fixture, seed, gen.START)
    cases = _cases(group, mailbox)
    for case in cases:
        case["count"] = [
            [group, "ac:v0:peer"],
            [group, "unverified"],
            [group, "mailbox:mbox-victim"],
            [group, f"mailbox:{mailbox}"],
        ]
        case["recorded"] = asyncio.run(_run(fixture, seed, gen.START, case))
    return {
        "about": "what a message that fails alone leaves in the store, recorded by a real engine",
        "group": group,
        "seed": seed,
        "start": gen.START,
        "cases": cases,
    }


def _mailbox(fixture: Path, seed: int, start: int) -> str:
    """The fixture runtime's own mailbox, from its identity."""

    async def read() -> str:
        case = {"failures": []}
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
            async with Runtime(
                config,
                clock=FakeClock(datetime.fromtimestamp(start, UTC)),
                keystore=keystore,
                options=Options(testing=Seeded(seed)),
                serve_api=False,
            ) as rt:
                del case
                return str(rt._engine.mailbox)

    return asyncio.run(read())
