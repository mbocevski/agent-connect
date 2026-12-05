"""A node's wait wakes on what only a relay proxy saw: a test often waits on a
list a proxy filter fills, and no daemon need change after the frame."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from websockets.asyncio.client import connect

from agentconnect_harness.cluster import WAIT, Node

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]


async def test_a_wait_wakes_on_a_frame_only_the_proxy_saw(group: GroupFixture) -> None:
    (a, b), _gid = await group(2)
    await a.idle()
    await b.idle()
    seen: list[dict[str, Any]] = []

    def record(frame: dict[str, Any]) -> list[dict[str, Any]]:
        seen.append(frame)
        return [frame]

    a.proxy.server_filters.append(record)
    waiting = asyncio.ensure_future(a.wait(lambda: bool(seen)))
    for _ in range(10):
        await asyncio.sleep(0)  # the wait finds nothing yet, and blocks
    assert not waiting.done()
    # A second connection through a's proxy: the relay's greeting passes its
    # filters, and no daemon takes part.
    async with connect(a.proxy.url) as raw:
        await asyncio.wait_for(raw.recv(), WAIT)
        await waiting
    assert seen
