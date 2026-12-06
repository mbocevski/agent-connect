"""A held message decided by another call between a route's check and its
own decision (SPEC 10.2): the human is told what happened to it, never a
decision that didn't take place. Rejecting a message a concurrent approval
released must not answer "rejected"."""

from __future__ import annotations

import random
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from agentconnect.runtime.engine import DaemonError, Engine
from agentconnect.store import Store

GROUP = "gHELDAAAAAAAAAAAAAAAAA"
NOW = 1_735_689_600


class Engineish:
    """The engine as its held-message routes see it: the real store and
    methods, and the effects outside the store ignored."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self._batch = None
        self.safety = types.SimpleNamespace(
            decide_task=lambda *_a, **_kw: None,
            audit=lambda *_a, **_kw: None,
            transcribe=lambda *_a, **_kw: None,
        )
        self._held_wake = types.SimpleNamespace(set=lambda: None)
        self._delivery_wake = types.SimpleNamespace(set=lambda: None)

    def now(self) -> int:
        return NOW

    def _record(self, *_a: Any) -> None:
        return None

    def _notify_soon(self, _events: Any) -> None:
        pass

    async def _notify(self, _event: Any) -> None:
        pass

    def _pulse(self) -> None:
        pass

    def _enqueue(self, *_a: Any) -> None:
        pass


for _name in (
    "_pending_hold",
    "_task_holds",
    "_audit_hold",
    "_drop_hold",
    "_already_decided",
):
    setattr(Engineish, _name, getattr(Engine, _name))


@pytest.fixture
def store(tmp_path: Path, rng: random.Random) -> Iterator[Store]:
    s = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    s._db.execute(
        "INSERT INTO groups (group_id, name, purpose, adapter, created_at, last_own_commit_at) "
        "VALUES (?, 'g', 'p', 'a', 0, 0)",
        [GROUP],
    )
    s.add_held(
        {
            "hold_id": "h1",
            "group_id": GROUP,
            "direction": "out",
            "sender": "ac:v0:me",
            "msg_id": "m1",
            "kind": "a2a.message",
            "size": 1,
            "payload": {"msg_id": "m1", "inner": {"kind": "a2a.message"}},
            "created_at": NOW,
            "expires_at": NOW + 3600,
        }
    )
    yield s
    s.close()


def _decided_meanwhile(store: Store, first: str) -> None:
    """Another call decides the hold `first` right after this call's check."""
    real = store.set_held_status

    def racing(hold_id: str, status: str) -> bool:
        real(hold_id, first)
        store.set_held_status = real  # type: ignore[method-assign]
        return real(hold_id, status)

    store.set_held_status = racing  # type: ignore[method-assign]


async def test_a_reject_that_lost_to_an_approval_says_it_was_approved(store: Store) -> None:
    engine = cast("Engine", Engineish(store))
    _decided_meanwhile(store, "approved")
    with pytest.raises(DaemonError) as err:
        await Engine.reject_message(engine, "h1")
    assert err.value.code == "already_decided"
    assert str(err.value) == "the held message was already approved"
    held = store.held("h1")
    assert held is not None
    assert held["status"] == "approved"


async def test_a_reject_that_lost_to_a_reject_answers_rejected(store: Store) -> None:
    engine = cast("Engine", Engineish(store))
    _decided_meanwhile(store, "rejected")
    answer = await Engine.reject_message(engine, "h1")
    assert answer["status"] == "rejected"


def test_an_approval_that_lost_to_a_reject_says_it_was_rejected(store: Store) -> None:
    engine = cast("Engine", Engineish(store))
    _decided_meanwhile(store, "rejected")
    with pytest.raises(DaemonError) as err:
        Engine.approve_message(engine, "h1")
    assert err.value.code == "already_decided"
    assert str(err.value) == "the held message was already rejected"
