"""The network goes away and nothing closes the relay connection: the node
notices by itself, says it is offline and connects again, and what waited
meanwhile arrives once, in both directions."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until

Frame = dict[str, Any]


# The Python daemon's pings are its WebSocket library's, on the system's
# clock, which no scenario moves.
@pytest.mark.parametrize("lost", ["the message", "the relay's answer"])
async def test_a_node_notices_a_connection_that_went_silent(
    cluster: Cluster, group: Callable[..., Awaitable[tuple[list[Node], str]]], lost: str
) -> None:
    (a, b), gid = await group(2)
    await _goes_silent_and_comes_back(cluster, a, b, gid, lost)


@pytest.mark.parametrize("lost", ["the message", "the relay's answer"])
async def test_a_member_that_joined_notices_it_too(
    cluster: Cluster, group: Callable[..., Awaitable[tuple[list[Node], str]]], lost: str
) -> None:
    """The member that joined is the one that a browser can be: it asks the
    relay with a frame of its own, since a page can't send a ping."""
    (first, joined), gid = await group(2)
    await _goes_silent_and_comes_back(cluster, joined, first, gid, lost)


async def _goes_silent_and_comes_back(
    cluster: Cluster, a: Node, b: Node, gid: str, lost: str
) -> None:
    await a.send(gid, {"text": "before"})
    assert await b.wait_texts(gid, 1) == ["before"]
    # The relay has said that it took it: until then a sends it again on the
    # next connection.
    await a.idle()
    sent: list[str] = []  # the message ids of a's messages the proxy passed on

    def record(frame: Frame) -> list[Frame]:
        if frame.get("t") == "send" and frame["env"]["kind"] == "application":
            sent.append(frame["env"]["msg_id"])
        return [frame]

    a.proxy.client_filters.append(record)
    if lost == "the message":
        a.proxy.unplug()
    else:

        def unplug_at_the_answer(frame: Frame) -> list[Frame]:
            if frame.get("t") == "accepted" and frame.get("msg_id") in sent:
                a.proxy.unplug()
                a.proxy.server_filters.remove(unplug_at_the_answer)
                return []
            return [frame]

        a.proxy.server_filters.append(unplug_at_the_answer)
    answer = await a.api(
        "POST", f"/v0/groups/{gid}/messages", {"body": {"text": "from a"}}, scope="agent"
    )
    if lost != "the message":
        await b.wait_texts(gid, 2)
    await b.send(gid, {"text": "from b"})
    assert a.link_connected  # nothing has told it yet
    await advance_until(cluster.advance, 5, lambda: not a.link_connected)
    assert not (await a.status())["relay"]["connected"]

    await advance_until(cluster.advance, 5, lambda: a.link_connected)
    await advance_until(cluster.advance, 5, lambda: len(b.adapter.texts(gid)) == 2)
    await advance_until(cluster.advance, 5, lambda: len(a.adapter.texts(gid)) == 1)
    tries = 1 if lost == "the message" else 2
    await advance_until(cluster.advance, 5, lambda: len(sent) >= tries)
    assert set(sent) == {answer["msg_id"]}
    # Whatever is still to come of either message comes before this one.
    await a.send(gid, {"text": "after"})
    assert (await b.wait_texts(gid, 3))[1:] == ["from a", "after"]
    assert a.adapter.texts(gid) == ["from b"]
