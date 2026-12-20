"""A node's wait wakes on what only a relay proxy saw: a test often waits on a
list a proxy filter fills, and no daemon need change after the frame."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from websockets.asyncio.client import connect

from agentconnect_harness.cluster import WAIT, Cluster

pytestmark = pytest.mark.rust_wired


async def test_a_wait_wakes_on_a_frame_only_the_proxy_saw(cluster: Cluster) -> None:
    a = await cluster.node("a")
    await a.connected()
    greetings: list[dict[str, Any]] = []

    # Only a greeting counts: the relay sends one to each new connection, and
    # the node's own passed before this filter. Whatever else the node still
    # exchanges with the relay is passed along and ignored.
    def record(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "challenge":
            greetings.append(frame)
        return [frame]

    a.proxy.server_filters.append(record)
    waiting = asyncio.ensure_future(a.wait(lambda: bool(greetings)))
    for _ in range(10):
        await asyncio.sleep(0)  # the wait finds nothing yet, and blocks
    assert not waiting.done()
    # A second connection through a's proxy, which no daemon takes part in.
    async with connect(a.proxy.url) as raw:
        await asyncio.wait_for(raw.recv(), WAIT)
        await waiting
    assert greetings
