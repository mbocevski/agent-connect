"""The network goes away and nothing closes the relay connection: the node
notices by itself, says it is offline and connects again, and what waited
meanwhile arrives once, in both directions."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until

pytestmark = pytest.mark.rust_wired


# The Python daemon's pings are its WebSocket library's, on the system's
# clock, which no scenario moves.
@pytest.mark.hosts("rust")
async def test_a_node_notices_a_connection_that_went_silent(
    cluster: Cluster, group: Callable[..., Awaitable[tuple[list[Node], str]]]
) -> None:
    (a, b), gid = await group(2)
    await a.send(gid, {"text": "before"})
    assert await b.wait_texts(gid, 1) == ["before"]

    a.proxy.unplug()
    await a.send(gid, {"text": "from the node that is cut off"})
    await b.send(gid, {"text": "to the node that is cut off"})
    assert a.link_connected  # nothing has told it yet
    await advance_until(cluster.advance, 5, lambda: not a.link_connected)
    assert not (await a.status())["relay"]["connected"]

    await advance_until(cluster.advance, 5, lambda: a.link_connected)
    await advance_until(cluster.advance, 5, lambda: len(b.adapter.texts(gid)) == 2)
    await advance_until(cluster.advance, 5, lambda: len(a.adapter.texts(gid)) == 1)
    # Long enough for another try of either message, had one been left over.
    for _ in range(12):
        await cluster.advance(10)
    await a.send(gid, {"text": "after"})
    assert (await b.wait_texts(gid, 3))[1:] == ["from the node that is cut off", "after"]
    assert a.adapter.texts(gid) == ["to the node that is cut off"]
