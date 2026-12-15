"""Held-message expiry (``Engine.expire_held``) over an item that can't
expire: a held row that can't be read is set aside on its own (status
``failed``, its plaintext gone), the human is told (``held_set_aside``),
and every other item still expires; a failure that may pass is tried
again on the next pass and holds up no other. The human's held routes
still answer."""

from __future__ import annotations

import random
import sqlite3
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.runtime import engine as eng
from agentconnect.runtime.api import SCOPE, ApiServer
from agentconnect.store import CorruptRowError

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


def _hold(engine: eng.Engine, gid: str, hold_id: str, expires_at: int) -> None:
    engine.store.add_held(
        {
            "hold_id": hold_id,
            "group_id": gid,
            "direction": "out",
            "sender": "ac:v0:me",
            "msg_id": f"m-{hold_id}",
            "kind": "a2a.message",
            "size": 5,
            "payload": {"msg_id": f"m-{hold_id}", "inner": {"kind": "a2a.message"}},
            "created_at": NOW - 100,
            "expires_at": expires_at,
        }
    )


def _status(engine: eng.Engine) -> dict[str, tuple[str, Any]]:
    rows = engine.store._db.execute("SELECT hold_id, status, payload FROM held")
    return {str(r[0]): (str(r[1]), r[2]) for r in rows}


def _events(engine: eng.Engine, kind: str) -> list[dict[str, Any]]:
    return [e["data"] for e in engine.store.events() if e["type"] == kind]


def _three_due_one_corrupt(engine: eng.Engine) -> str:
    gid = engine.create_group("g", "")
    for hold_id in ("h1", "h2", "h3"):
        _hold(engine, gid, hold_id, NOW - 1)
    engine.store._db.execute("UPDATE held SET payload = 'not json' WHERE hold_id = 'h2'")
    return gid


async def test_a_corrupt_held_row_is_set_aside_and_every_other_expires(runtime: Runtime) -> None:
    """One held row whose payload isn't JSON, among good ones past their
    window: the good ones expire, the corrupt one ends ``failed`` with its
    plaintext gone, the human hears ``held_set_aside`` (metadata only),
    and the pass doesn't fail. Before the fix, the listing of pending
    items raised on that row, so no item ever expired again."""
    engine = runtime._engine
    gid = _three_due_one_corrupt(engine)
    await engine.expire_held()
    assert _status(engine) == {
        "h1": ("expired", None),
        "h2": ("failed", None),
        "h3": ("expired", None),
    }
    assert [e["hold_id"] for e in _events(engine, "held_expired")] == ["h1", "h3"]
    assert _events(engine, "held_set_aside") == [
        {"hold_id": "h2", "group_id": gid, "direction": "out", "failure": "unreadable"}
    ]
    # The agent's own send won't go out: it is told at once.
    assert [e for e in _events(engine, "send_failed") if e["code"] == "set_aside"] == [
        {"msg_id": "m-h2", "hold_id": "h2", "code": "set_aside"}
    ]
    # A second pass changes nothing: the item set aside isn't tried again.
    before = engine.store.events()
    await engine.expire_held()
    assert engine.store.events() == before
    assert _status(engine)["h2"] == ("failed", None)


async def test_the_timer_sets_a_row_that_cant_be_read_aside_at_once(runtime: Runtime) -> None:
    """A row that can't be read has no window to wait for: the held timer's
    next pass sets it aside at once, though it is the only one held."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    _hold(engine, gid, "h1", NOW + 3600)
    engine.store._db.execute("UPDATE held SET payload = 'not json' WHERE hold_id = 'h1'")
    await engine._held_timer_step()
    assert _status(engine) == {"h1": ("failed", None)}


async def test_a_column_of_the_wrong_type_is_unreadable_too(runtime: Runtime) -> None:
    """A row whose size isn't a number can't be read either: set aside, and
    listed without the column that couldn't be read."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    _hold(engine, gid, "h1", NOW + 100)
    engine.store._db.execute("UPDATE held SET size = 'big' WHERE hold_id = 'h1'")
    await engine.expire_held()
    assert _status(engine) == {"h1": ("failed", None)}
    (listed,) = engine.held_messages(set_aside=True)
    assert "size" not in listed
    assert listed["approvable"] is False
    assert listed["hold_id"] == "h1"
    assert engine.held_messages() == [], "the agent's listing shows pending items only"


async def test_a_failure_that_may_pass_holds_up_no_other_and_is_raised_after(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drop that fails with the store's error (it may pass next time):
    every other item due still expires, the failure is raised once all
    were tried, and the item expires on the next pass."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    for hold_id in ("h1", "h2", "h3"):
        _hold(engine, gid, hold_id, NOW - 1)
    drop = engine._drop_hold
    failed = []

    def flaky(item: dict[str, Any], status: str, code: str) -> list[Any]:
        if item["hold_id"] == "h1" and not failed:
            failed.append(item["hold_id"])
            raise sqlite3.OperationalError("database is locked")
        return drop(item, status, code)

    monkeypatch.setattr(engine, "_drop_hold", flaky)
    with pytest.raises(sqlite3.OperationalError):
        await engine.expire_held()
    assert {h: s for h, (s, _) in _status(engine).items()} == {
        "h1": "pending",
        "h2": "expired",
        "h3": "expired",
    }
    await engine.expire_held()
    assert _status(engine)["h1"] == ("expired", None)
    assert _events(engine, "held_set_aside") == []


async def test_a_drop_that_fails_for_good_sets_the_item_aside(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drop that meets a row the store can't read sets the item aside;
    the others expire and the pass doesn't fail."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    for hold_id in ("h1", "h2"):
        _hold(engine, gid, hold_id, NOW - 1)
    drop = engine._drop_hold

    def broken(item: dict[str, Any], status: str, code: str) -> list[Any]:
        if item["hold_id"] == "h1":
            raise CorruptRowError("inbox")
        return drop(item, status, code)

    monkeypatch.setattr(engine, "_drop_hold", broken)
    await engine.expire_held()
    assert {h: s for h, (s, _) in _status(engine).items()} == {"h1": "failed", "h2": "expired"}
    assert _events(engine, "held_set_aside") == [
        {"hold_id": "h1", "group_id": gid, "direction": "out", "failure": "fails"}
    ]


async def test_a_drop_that_meets_a_bug_is_never_set_aside(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a row the store can't read is set aside: a drop that fails with
    anything else (here a TypeError, a bug) leaves the item pending with its
    payload, records no held_set_aside, and the pass raises it after the
    others expired."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    for hold_id in ("h1", "h2"):
        _hold(engine, gid, hold_id, NOW - 1)
    drop = engine._drop_hold

    def buggy(item: dict[str, Any], status: str, code: str) -> list[Any]:
        if item["hold_id"] == "h1":
            raise TypeError("a bug")
        return drop(item, status, code)

    monkeypatch.setattr(engine, "_drop_hold", buggy)
    with pytest.raises(TypeError):
        await engine.expire_held()
    status = _status(engine)
    assert status["h1"][0] == "pending"
    assert status["h1"][1] is not None, "its payload stays"
    assert status["h2"] == ("expired", None)
    assert _events(engine, "held_set_aside") == []


async def test_the_held_routes_answer_with_a_corrupt_row(runtime: Runtime) -> None:
    """Each of the human's held routes runs expiry first: with a corrupt
    row they still answer. The item set aside stays listed, metadata only,
    not approvable; reading, approving or rejecting it is refused
    ``set_aside`` and changes nothing."""
    engine = runtime._engine
    gid = _three_due_one_corrupt(engine)
    _hold(engine, gid, "h4", NOW + 100)
    server = ApiServer(engine)
    human = {SCOPE: "human"}
    listed = await server._list_approvals(human, {})
    messages = listed["messages"]
    assert [m["hold_id"] for m in messages] == ["h4", "h2"]
    assert "approvable" not in messages[0]
    assert messages[1]["approvable"] is False
    assert set(messages[1]) == set(messages[0]) | {"approvable"}
    for call in (server._held_message, server._approve_message, server._reject_message):
        with pytest.raises(eng.DaemonError) as refused:
            await call({**human, "hid": "h2"}, {})
        assert (refused.value.code, str(refused.value)) == (
            "set_aside",
            "this held message couldn't be read; it was set aside",
        )
    assert _status(engine)["h2"] == ("failed", None)
    assert len(_events(engine, "held_set_aside")) == 1
    shown = await server._held_message({**human, "hid": "h4"}, {})
    assert shown["hold_id"] == "h4"
    # The agent's own listing has its pending sends only.
    assert [m["hold_id"] for m in (await server._list_approvals({}, {}))["messages"]] == ["h4"]


async def test_the_held_routes_answer_when_expiry_fails(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Expiry failing on a pass (the store's error) is logged, and each of
    the human's held routes still answers."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    _hold(engine, gid, "h1", NOW + 100)

    async def failing() -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(engine, "expire_held", failing)
    server = ApiServer(engine)
    human = {SCOPE: "human"}
    assert [m["hold_id"] for m in (await server._list_approvals(human, {}))["messages"]] == ["h1"]
    assert (await server._held_message({**human, "hid": "h1"}, {}))["hold_id"] == "h1"
    assert (await server._reject_message({**human, "hid": "h1"}, {}))["status"] == "rejected"
    with pytest.raises(eng.DaemonError):
        await server._approve_message({**human, "hid": "h1"}, {})


async def test_the_agents_approvals_answer_when_expiry_fails(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The agent's approvals run expiry first too: a pass that fails is
    logged, and its own held sends are still listed."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    _hold(engine, gid, "h1", NOW + 100)

    async def failing() -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(engine, "expire_held", failing)
    listed = await ApiServer(engine)._list_approvals({}, {})
    assert [m["hold_id"] for m in listed["messages"]] == ["h1"]


def _held_update(engine: eng.Engine, gid: str, msg_id: str, expires_at: int) -> str:
    """A peer's held update of task T1, waiting in its inbox row."""
    inner = {"kind": "a2a.task_status", "body": {"taskId": "T1", "status": {"state": "w"}}}
    delivery = {
        "group_id": gid,
        "msg_id": msg_id,
        "kind": inner["kind"],
        "body": inner["body"],
        "sender": {"identity": "ac:v0:peer", "instance_id": "i-peer", "verified": True},
        "to": [],
        "addressed_to_me": False,
        "scope": "group",
        "trust_state": {},
        "origin": "peer",
        "hop": 0,
        "inner": inner,
    }
    engine.store.record_inbox("ac:v0:peer", msg_id, gid, "held", NOW - 100, delivery=delivery)
    hold_id = f"h-{msg_id}"
    engine.store.add_held(
        {
            "hold_id": hold_id,
            "group_id": gid,
            "direction": "in",
            "sender": "ac:v0:peer",
            "msg_id": msg_id,
            "kind": inner["kind"],
            "size": 5,
            "task_id": "T1",
            "inbox_seq": engine.store.inbox_seq("ac:v0:peer", msg_id),
            "created_at": NOW - 100,
            "expires_at": expires_at,
        }
    )
    return hold_id


async def test_approving_a_task_leaves_its_update_past_its_window_held(
    runtime: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With expiry failing, approving a task's update must not release
    another of its updates that is past its window: that one stays held,
    to be dropped by a later pass."""
    engine = runtime._engine
    gid = engine.create_group("g", "")
    late = _held_update(engine, gid, "m-late", NOW - 1)
    fresh = _held_update(engine, gid, "m-fresh", NOW + 100)

    async def failing() -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(engine, "expire_held", failing)
    server = ApiServer(engine)
    answer = await server._approve_message({SCOPE: "human", "hid": fresh}, {})
    assert answer["status"] == "approved"
    assert _status(engine)[late][0] == "pending"
    assert engine.store.inbox_state("ac:v0:peer", "m-late") == "held"
    assert engine.store.inbox_state("ac:v0:peer", "m-fresh") == "pending"
