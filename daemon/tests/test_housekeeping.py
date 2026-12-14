"""The housekeeping pass (``Engine.expire``): a step that fails on every
pass holds up none of the steps after it."""

from __future__ import annotations

import json
import random
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore, KeystoreError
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


def _spy_on_the_later_steps(engine: eng.Engine, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    ran: list[str] = []
    invites = engine.store.invites
    pending_joins = engine.store.pending_joins

    def spy(step: str, result: Any = None) -> Any:
        def call(*_a: Any, **_kw: Any) -> Any:
            ran.append(step)
            return result

        return call

    async def held() -> None:
        ran.append("held")

    monkeypatch.setattr(
        engine.store, "invites", lambda status: ran.append("invites") or invites(status)
    )
    monkeypatch.setattr(
        engine.store, "pending_joins", lambda: ran.append("joins") or pending_joins()
    )
    monkeypatch.setattr(engine, "_forget_old", spy("hops"))
    monkeypatch.setattr(eng.replay, "purge", spy("join_ledger"))
    monkeypatch.setattr(engine, "expire_held", held)
    monkeypatch.setattr(engine.safety, "purge", spy("safety"))
    monkeypatch.setattr(engine, "_trim_tables", spy("tables"))
    return ran


async def test_a_step_failing_for_good_holds_up_none_after_it(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kept secrets' list no pass can read fails its step every time;
    every pass still runs the invites, joins and retention steps, and then
    raises that failure. Before the fix the pass stopped there, so nothing
    after it ever ran again and the store grew without bound."""
    engine = runtime._engine
    engine.store.kv_set(eng.KEPT_SECRETS, "x")
    ran = _spy_on_the_later_steps(engine, monkeypatch)
    for _ in range(2):
        ran.clear()
        with pytest.raises(json.JSONDecodeError):
            await engine.expire()
        assert ran == ["invites", "joins", "hops", "join_ledger", "held", "safety", "tables"]
    # Before a frame it fails nothing: logged, and the next frame tries again.
    ran.clear()
    await engine._housekeeping()
    assert ran[-1] == "tables"


async def test_a_failing_pass_on_reconnect_still_checks_the_joins(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On (re)connect, a housekeeping pass that fails holds up neither the
    pending joins' check nor the unregistered invites'."""
    engine = runtime._engine
    engine.store.kv_set(eng.KEPT_SECRETS, "x")
    after: list[str] = []

    async def check_joins() -> None:
        after.append("check_joins")

    async def abandon() -> None:
        after.append("abandon")

    monkeypatch.setattr(engine, "check_joins", check_joins)
    monkeypatch.setattr(engine, "_abandon_unregistered_invites", abandon)
    await engine._on_connected()
    assert after == ["check_joins", "abandon"]


async def test_an_invite_whose_secret_can_be_neither_deleted_nor_kept_stays_open(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the kept list unreadable, an expired invite whose secret the
    keystore can't delete now stays open, so a later pass still deletes its
    secret; ended, nothing would ever delete it (SPEC 6.3). Another expired
    invite, whose secret goes, still ends."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    engine.store.kv_set(eng.KEPT_SECRETS, "x")
    for invite_id in ("deferred", "deleted"):
        engine.store.add_invite(invite_id, gid, NOW - 10, 1, NOW - 100)
    delete = engine.keystore.delete

    def deferring(name: str) -> None:
        if name == "invite/deferred":
            raise KeystoreError("locked")
        delete(name)

    monkeypatch.setattr(engine.keystore, "delete", deferring)
    with pytest.raises(json.JSONDecodeError):
        await engine.expire()
    assert (engine.store.invite("deferred") or {}).get("status") == "open"
    assert (engine.store.invite("deleted") or {}).get("status") == "expired"
    # Once the list is readable again, the next pass keeps it and ends it.
    engine.store.kv_set(eng.KEPT_SECRETS, "[]")
    await engine.expire()
    assert (engine.store.invite("deferred") or {}).get("status") == "expired"
    assert json.loads(engine.store.kv_get(eng.KEPT_SECRETS) or "[]") == ["invite/deferred"]
