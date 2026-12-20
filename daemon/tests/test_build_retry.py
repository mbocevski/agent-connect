"""A commit's build that meets a failure that may pass (the core's
transient kind, or a panic in it) runs its row again, counted toward the
row's tries, and fails the row once they run out. A locked keystore waits,
uncounted, for its unlock."""

from __future__ import annotations

import random
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore, KeystoreError, KeystoreNameError
from agentconnect.relay import NotConnectedError
from agentconnect.runtime import Options, Runtime
from agentconnect.runtime import engine as eng

NOW = 1_800_000_000


@pytest.fixture
async def runtime(tmp_path: Path, rng: random.Random) -> AsyncIterator[Runtime]:
    rt = Runtime(
        Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=tmp_path / "data",
            keystore="file",
        ),
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    try:
        yield rt
    finally:
        await rt.stop(flush=0)


def _transient() -> ac.AgentConnectError:
    e = ac.AgentConnectError("storage")
    e.kind = "transient"  # type: ignore[attr-defined]
    return e


async def test_a_build_that_fails_for_now_once_goes_through(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The row runs again with its intent kept, and is built the next time."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    seq = engine.store.enqueue("commit", gid, {"intent": {"type": "update"}}, NOW)
    real = engine._build
    calls: list[str] = []

    def failing_once(group_id: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        calls.append(intent["type"])
        if len(calls) == 1:
            raise _transient()
        return real(group_id, intent)

    monkeypatch.setattr(engine, "_build", failing_once)
    row, group = engine.store.outbox_row(seq), engine.store.group(gid)
    assert row is not None
    assert group is not None
    with pytest.raises(eng.TransientError):
        await engine._run_commit(row, group)
    assert "env" not in (engine.store.outbox_row(seq) or row).payload, "nothing built yet"
    # Built now; its send meets the link down, as any send does here.
    with pytest.raises(NotConnectedError):
        await engine._run_commit(row, group)
    assert "env" in (engine.store.outbox_row(seq) or row).payload
    assert calls == ["update", "update"]


async def test_a_build_that_panics_every_time_fails_its_row_once_the_tries_run_out(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Counted toward the row's tries as a "not now": the row fails, not
    built, after MAX_COMMIT_ATTEMPTS, and the group's next row runs."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    seq = engine.store.enqueue("commit", gid, {"intent": {"type": "update"}}, NOW)
    built: list[dict[str, Any]] = []

    def panicking(_group_id: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        built.append(intent)
        msg = "the core panicked"
        raise ac.CoreError(msg)

    monkeypatch.setattr(engine, "_build", panicking)
    row, group = engine.store.outbox_row(seq), engine.store.group(gid)
    assert row is not None
    assert group is not None
    for _ in range(eng.MAX_COMMIT_ATTEMPTS - 1):
        with pytest.raises(eng.TransientError):
            await engine._run_commit(row, group)
    assert await engine._run_commit(row, group) == "failed"
    assert engine._fail_codes[seq] == "not_built"
    assert len(built) == eng.MAX_COMMIT_ATTEMPTS
    # The group's next commit is built: nothing of the first holds it.
    following = engine.store.enqueue("commit", gid, {"intent": {"type": "proposals"}}, NOW)
    nothing = ac.AgentConnectError("nothing")
    nothing.kind = "nothing_to_commit"  # type: ignore[attr-defined]

    def benign(_group_id: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        built.append(intent)
        raise nothing

    monkeypatch.setattr(engine, "_build", benign)
    next_row = engine.store.outbox_row(following)
    assert next_row is not None
    assert await engine._run_commit(next_row, group) == "failed"
    assert built[-1] == {"type": "proposals"}
    assert engine._fail_codes[following] == eng.BENIGN


async def test_a_build_that_meets_a_locked_keystore_waits_however_long(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A locked or unavailable keystore (a join's Add reads its invite's
    secret) waits for the human to unlock it: the row runs again past
    MAX_COMMIT_ATTEMPTS, never failed or counted, and is built once the
    keystore unlocks. A name the keystore refuses is no wait."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    seq = engine.store.enqueue("commit", gid, {"intent": {"type": "update"}}, NOW)
    real = engine._build
    locked = [True]

    def reading(group_id: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        if locked[0]:
            msg = "locked"
            raise KeystoreError(msg)
        return real(group_id, intent)

    monkeypatch.setattr(engine, "_build", reading)
    row, group = engine.store.outbox_row(seq), engine.store.group(gid)
    assert row is not None
    assert group is not None
    for _ in range(2 * eng.MAX_COMMIT_ATTEMPTS):
        with pytest.raises(eng.TransientError):
            await engine._run_commit(row, group)
    assert seq not in engine._refusals, "uncounted"
    assert seq not in engine._fail_codes
    locked[0] = False
    # Built now; its send meets the link down, as any send does here.
    with pytest.raises(NotConnectedError):
        await engine._run_commit(row, group)
    assert "env" in (engine.store.outbox_row(seq) or row).payload

    def refused_name(_group_id: bytes, _intent: dict[str, Any]) -> dict[str, Any]:
        msg = "bad name"
        raise KeystoreNameError(msg)

    following = engine.store.enqueue("commit", gid, {"intent": {"type": "update"}}, NOW)
    monkeypatch.setattr(engine, "_build", refused_name)
    next_row = engine.store.outbox_row(following)
    assert next_row is not None
    with pytest.raises(KeystoreNameError):
        await engine._run_commit(next_row, group)
