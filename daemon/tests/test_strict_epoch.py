"""The group's epoch, read to compare a message's with, is read strictly: a
core failure that may pass (a panic, a storage, key, randomness or internal
failure) is raised as it is, so the inbound worker retries the message,
never judging it against epoch 0; a refusal (a group the core doesn't hold)
reads as epoch 0, as before. Where the epoch is only shown, 0 stands in.

Each test opens a real engine, with no relay, on its own copy of the
data-directory fixture (``testdata/data-dir``), with the core client's epoch
read scripted."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.runtime.engine import Engine, _transient

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "testdata" / "data-dir"
EXPECTED = json.loads((ROOT / "testdata" / "data-dir.json").read_text())
START = 1_735_689_600
GROUP = str(EXPECTED["group_id"])


class _Epoch:
    """The core client, its epoch read scripted: ``ok``, ``transient`` (a
    panic) or ``refused`` (a group the core doesn't hold)."""

    def __init__(self, client: Any) -> None:
        self._client = client
        self.read = "ok"
        self.proposed: list[bytes] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    def epoch(self, gid: bytes) -> int:
        if self.read == "transient":
            raise ac.CoreError("panicked")
        if self.read == "refused":
            error = ac.AgentConnectError("unknown group")
            error.kind = "malformed"  # type: ignore[attr-defined]
            raise error
        return int(self._client.epoch(gid))

    def propose_leave(self, gid: bytes) -> Any:
        self.proposed.append(gid)
        return self._client.propose_leave(gid)


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    data = tmp_path / "data"
    data.mkdir()
    for name in ("daemon.sqlite3", "mls.sqlite3"):
        shutil.copyfile(FIXTURE / name, data / name)
    keystore = FileKeystore(data / "keys")
    keystore.put("db_key", hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest())
    config = Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=data,
        keystore="file",
        api_socket=tmp_path / "s.sock",
    )
    runtime = Runtime(
        config,
        clock=FakeClock(datetime.fromtimestamp(START, UTC)),
        keystore=keystore,
        options=Options(testing=Seeded(int(EXPECTED["seed"]))),
        serve_api=False,
    )
    async with runtime as rt:
        engine = rt._engine
        cast("Any", engine).client = _Epoch(engine.client)
        yield engine


def _read(engine: Engine, how: str) -> None:
    cast("Any", engine.client).read = how


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _commit(msg_id: str, epoch: int) -> dict[str, Any]:
    return {
        "v": 0,
        "kind": "commit",
        "msg_id": msg_id,
        "sender": "mbox-peer",
        "group_id": GROUP,
        "epoch": epoch,
        "ct": "Y3Q",
    }


async def test_the_strict_read_raises_what_may_pass_and_reads_a_refusal_as_0(
    engine: Engine,
) -> None:
    gid = _unb64(GROUP)
    current = engine._core_epoch_strict(gid)
    assert current == int(EXPECTED["epoch"])
    _read(engine, "refused")
    assert engine._core_epoch_strict(gid) == 0
    assert engine._core_epoch(gid) == 0
    _read(engine, "transient")
    with pytest.raises(ac.CoreError) as raised:
        engine._core_epoch_strict(gid)
    assert _transient(raised.value), "the inbound worker retries it"
    assert engine._core_epoch(gid) == 0, "only shown: 0 stands in"


async def test_a_failed_commit_retries_rather_than_judge_itself_behind(engine: Engine) -> None:
    """A commit the core didn't merge is behind the group only if it is at
    the group's epoch or later; a read that may pass retries the failure,
    so nothing is recorded and the group isn't marked."""
    _read(engine, "transient")
    with pytest.raises(ac.CoreError):
        await engine._fail_message(_commit("f-1", 0), ValueError("x"))
    assert engine.store.inbox_state("mbox-peer", "f-1") is None
    group = engine.store.group(GROUP)
    assert group is not None
    assert not group.out_of_sync
    # Read again, it records the failure as it would have.
    _read(engine, "ok")
    assert await engine._fail_message(_commit("f-1", 0), ValueError("x")) == "failed"
    assert engine.store.inbox_state("mbox-peer", "f-1") == "failed"


async def test_a_refused_commit_retries_rather_than_mark_the_group(engine: Engine) -> None:
    """A commit the core refused moves the group on without this member
    only if it is at the group's epoch or later; a read that may pass
    retries it rather than mark the group out of sync against epoch 0. The
    read comes before the ack: a refused message has no journal entry, so
    one acked before the read raised would never come again."""
    refused = ac.AgentConnectError("refused")
    refused.kind = "malformed"  # type: ignore[attr-defined]
    acked: list[str] = []
    real_ack = engine._ack

    async def ack(msg_id: str) -> None:
        acked.append(msg_id)
        await real_ack(msg_id)

    engine._ack = ack  # type: ignore[method-assign]
    _read(engine, "transient")
    with pytest.raises(ac.CoreError):
        await engine._rejected(GROUP, _commit("r-1", 0), refused)
    assert acked == [], "not acked before the read"
    group = engine.store.group(GROUP)
    assert group is not None
    assert not group.out_of_sync
    _read(engine, "ok")
    await engine._rejected(GROUP, _commit("r-1", int(EXPECTED["epoch"])), refused)
    group = engine.store.group(GROUP)
    assert group is not None
    assert group.out_of_sync
    assert group.out_of_sync_reason == "commit_rejected"


async def test_a_leave_proposal_isnt_sent_under_epoch_0(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The leave proposal after a SAS mismatch carries the epoch the relay
    and the members check it against: while the epoch can't be read, none is
    made. The epoch is read first, so the core makes no proposal that isn't
    sent, and the leave stays under way."""
    group = engine.store.group(GROUP)
    assert group is not None
    leaves = engine.groups.mismatch_leaves
    engine.store.update_group(GROUP, status="left")
    leaves.begin(GROUP, engine.now())
    monkeypatch.setattr(engine, "drained", lambda: True)
    # Someone else owns the group: the leave needs no hand-over.
    monkeypatch.setattr(engine.groups, "owner_must_transfer", lambda _gid: False)
    _read(engine, "transient")
    await leaves.step()
    assert cast("Any", engine.client).proposed == [], "no proposal made"
    assert leaves.keeps(GROUP), "tried again later"
