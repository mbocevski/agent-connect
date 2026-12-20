"""Vectors of the runtime-group-rejected.json file: what a group message the
core refused does, as a real Python engine records it
(``Engine._rejected``), for the node's (``runtime/src/node/route.rs``).

Each case opens the Python runtime, with no relay, on its own copy of the
data-directory fixture (``testdata/data-dir``), on the fake clock's start
and the fixture's seed (``testdata/data-dir.json``), sets the group up as
the case says, and hands ``_rejected`` its envelope and the core's refusal
once per call. The core's epoch read is scripted: ``ok`` reads the core,
``transient`` fails as a panic in the core does. It records whether a call
raised a failure that may pass, how many acks were sent, the inbox rows
written, the group's row (status, out-of-sync mark and reason) and the
events written (group, type, data, time, and ``<id>`` for an event with an
id: the Python draws ids from the OS). The Rust node replays each case on
the same fixture, seed and clock; its transient read is the core's store
failing under the open node.
"""

import asyncio
import hashlib
import json
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.runtime.engine import TransientError, _may_pass

FILE = "runtime-group-rejected.json"

DB_KEY_LABEL = b"agentconnect/test/data-dir-db-key"
# The core's own text for a refusal: an unauthorized commit's reaches the
# human's event (``detail``), the others' only their kind.
MESSAGES = {
    "transient": "storage: disk I/O error",
    "own_commit_lost": "own commit lost",
    "duplicate": "message already processed",
    "unauthorized": "unauthorized commit: committer may not remove members",
    "malformed": "malformed input: bad ciphertext",
    "authentication": "authentication failed",
    "sender_mismatch": "sender mismatch: envelope sender",
}


class _Epoch:
    """The core client, its epoch read scripted."""

    def __init__(self, client: Any) -> None:
        self._client = client
        self.read = "ok"

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    def epoch(self, gid: bytes) -> int:
        if self.read == "transient":
            raise ac.CoreError("panicked")
        return int(self._client.epoch(gid))


def _cases(group: str) -> list[dict[str, Any]]:
    def env(kind: str, epoch: int, msg_id: str = "m-1") -> dict[str, Any]:
        return {
            "v": 0,
            "kind": kind,
            "group_id": group,
            "epoch": epoch,
            "msg_id": msg_id,
            "sender": "PeerMailbox___________",
            "ct": "Y3Q",
        }

    def call(
        refusal: str | None, kind: str = "commit", epoch: int = 0, msg_id: str = "m-1"
    ) -> dict[str, Any]:
        return {"env": env(kind, epoch, msg_id), "refusal": refusal}

    cases: list[dict[str, Any]] = []
    for refusal in (None, *MESSAGES):
        for kind in ("commit", "proposal", "application"):
            cases.append({"name": f"{refusal or 'no kind'} {kind}", "calls": [call(refusal, kind)]})
    cases += [
        {"name": "malformed commit from ahead", "calls": [call("malformed", epoch=1)]},
        {"name": "unauthorized commit from ahead", "calls": [call("unauthorized", epoch=1)]},
        {
            "name": "malformed commit, epoch read transient",
            "read": "transient",
            "calls": [call("malformed")],
        },
        {
            "name": "unauthorized commit, epoch read transient",
            "read": "transient",
            "calls": [call("unauthorized")],
        },
        {
            "name": "own commit lost, epoch read transient",
            "read": "transient",
            "calls": [call("own_commit_lost")],
        },
        {
            "name": "duplicate, epoch read transient",
            "read": "transient",
            "calls": [call("duplicate")],
        },
        {
            "name": "malformed proposal, epoch read transient",
            "read": "transient",
            "calls": [call("malformed", "proposal")],
        },
        {
            "name": "unauthorized commit twice under new ids",
            "calls": [call("unauthorized", msg_id="m-1"), call("unauthorized", msg_id="m-2")],
        },
        {
            "name": "own commit lost twice",
            "calls": [call("own_commit_lost", msg_id="m-1"), call("own_commit_lost", msg_id="m-2")],
        },
        {
            "name": "malformed commit, group already out of sync",
            "setup": "out_of_sync",
            "calls": [call("malformed")],
        },
        {
            "name": "unauthorized commit, the group's row at epoch 3",
            "setup": "row_epoch_3",
            "calls": [call("unauthorized", epoch=3)],
        },
        {
            "name": "own commit lost, the group's row at epoch 3",
            "setup": "row_epoch_3",
            "calls": [call("own_commit_lost")],
        },
    ]
    return cases


def _error(refusal: str | None) -> Exception:
    if refusal is None:
        # A header that doesn't parse, before the core: no kind.
        return ac.AgentConnectError("header")
    if refusal == "transient":
        return ac.CoreError(MESSAGES[refusal])
    error = ac.AgentConnectError(MESSAGES[refusal])
    error.kind = refusal  # type: ignore[attr-defined]
    return error


def _setup(store: Any, group: str, setup: str | None) -> None:
    if setup == "out_of_sync":
        store.update_group(group, out_of_sync=True, out_of_sync_reason="earlier")
    elif setup == "row_epoch_3":
        store.update_group(group, epoch=3)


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
            _setup(store, group, case.get("setup"))
            client = _Epoch(engine.client)
            client.read = case.get("read", "ok")
            cast("Any", engine).client = client
            acks: list[str] = []

            async def ack(msg_id: str) -> None:
                acks.append(msg_id)

            engine._ack = ack  # type: ignore[method-assign]
            before = store._all("SELECT COALESCE(MAX(seq), 0) FROM events")[0][0]
            raised = []
            for c in case["calls"]:
                try:
                    await engine._rejected(group, c["env"], _error(c["refusal"]))
                    raised.append(None)
                except TransientError:
                    raised.append("transient")
                except (ac.AgentConnectError, ac.CoreError) as e:
                    # Only the strict epoch read raises the core's error.
                    if not _may_pass(e):
                        raise
                    raised.append("transient")
            row = store._one(
                "SELECT status, out_of_sync, out_of_sync_reason FROM groups WHERE group_id = ?",
                group,
            )
            inbox = [
                list(r)
                for r in store._all(
                    "SELECT sender, msg_id, group_id, state, received_at FROM inbox "
                    "WHERE msg_id LIKE 'm-%' "
                    "ORDER BY msg_id"
                )
            ]
            events = [
                [g, kind, json.loads(body), at, None if event_id is None else "<id>"]
                for g, kind, body, at, event_id in store._all(
                    "SELECT group_id, type, data, at, event_id FROM events WHERE seq > ? "
                    "ORDER BY seq",
                    before,
                )
            ]
            return {
                "raised": raised,
                "acks": acks,
                "inbox": inbox,
                "group": None if row is None else list(row),
                "events": events,
            }


def vectors(gen: Any) -> dict[str, Any]:
    fixture = Path(gen.ROOT) / "testdata" / "data-dir"
    expected = json.loads((Path(gen.ROOT) / "testdata" / "data-dir.json").read_text())
    group, seed = expected["group_id"], expected["seed"]
    cases = _cases(group)
    for case in cases:
        case["recorded"] = asyncio.run(_run(fixture, seed, gen.START, group, case))
    return {
        "about": "what a group message the core refused does",
        "group": group,
        "seed": seed,
        "start": gen.START,
        "messages": MESSAGES,
        "cases": cases,
    }
