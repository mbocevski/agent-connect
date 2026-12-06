"""The fork watch (SPEC 8.3) watches only instances it can hear from: one
stored without a mailbox id, or with one that isn't text, can never send an
authenticated message, so it is no survivor. Watching it would only keep an
inert watch row alive, under a made-up name, and never end it."""

from __future__ import annotations

import asyncio
import types
from typing import Any

from agentconnect.runtime.forkwatch import ForkWatch, key

GROUP = "gFORKAAAAAAAAAAAAAAAAA"


def _engine(instances: list[dict[str, Any]], kv: dict[str, str]) -> Any:
    async def emit(*_a: Any, **_kw: Any) -> None:
        pass

    return types.SimpleNamespace(
        mailbox="mb-me",
        now=lambda: 0,
        drained=lambda: True,
        emit=emit,
        store=types.SimpleNamespace(
            kv_get=kv.get,
            kv_set=kv.__setitem__,
            kv_delete=lambda k: kv.pop(k, None),
            members=lambda _g: [types.SimpleNamespace(identity="ac:v0:x", instances=instances)],
        ),
    )


ODD = [
    {"instance_id": "i-none"},
    {"mailbox_id": None},
    {"mailbox_id": True},
    {"mailbox_id": 7},
    {"mailbox_id": ["mb-a1"]},
    {"mailbox_id": {"a": 1}},
    {"mailbox_id": ""},
]


def test_an_instance_without_a_text_mailbox_is_never_watched() -> None:
    kv: dict[str, str] = {}
    watch = ForkWatch(_engine([*ODD, {"mailbox_id": "mb-a1"}], kv))
    assert watch.others(GROUP) == {"mb-a1"}


def test_the_watch_ends_once_every_instance_it_can_hear_followed() -> None:
    kv: dict[str, str] = {}
    engine = _engine([*ODD, {"mailbox_id": "mb-a1"}], kv)
    watch = ForkWatch(engine)
    before = watch.others(GROUP)
    watch.after_commit(GROUP, 5, True, before)
    assert key(GROUP) in kv
    group: Any = types.SimpleNamespace(group_id=GROUP)
    asyncio.run(watch.heard(group, "mb-a1", 5))
    assert key(GROUP) not in kv


def test_with_only_unheard_instances_there_is_no_watch() -> None:
    kv: dict[str, str] = {}
    watch = ForkWatch(_engine(ODD, kv))
    watch.after_commit(GROUP, 5, True, watch.others(GROUP))
    assert key(GROUP) not in kv
