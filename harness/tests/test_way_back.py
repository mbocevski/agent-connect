"""A member that fell behind asks its group for a way back (ADR-014), and only
over a relay that passes such a request on. Clients are upgraded before their
relay: an older one refuses the envelope without saying which one it refused."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.proxy import Frame
from agentconnect_harness.wire import new_msg_id

Advance = Callable[[float], Awaitable[None]]

DAY = 24 * 3600


def info(node: Node, gid: str) -> dict[str, Any]:
    held = node.group_info(gid)
    assert held is not None
    return held


def names_no_way_back(frame: Frame) -> list[Frame]:
    """The relay's `ready` as an older one sends it."""
    if frame.get("t") == "ready":
        named = [f for f in frame.get("features", []) if f != "resync_request"]
        return [{**frame, "features": named}]
    return [frame]


async def fall_behind(node: Node, other: Node, gid: str) -> None:
    """The relay loses a commit of ``other``'s for ``node``, and says so."""
    node.proxy.drop_deliveries(lambda e: e["kind"] == "commit" and e["group_id"] == gid)
    epoch = node.epoch(gid)
    await other.change_policy(gid, {"max_members": 5})
    await other.wait(lambda: other.epoch(gid) == epoch + 1)
    await other.idle()
    lost = {"t": "queue_overflow", "group_id": gid, "msg_id": new_msg_id()}
    await node.proxy.inject({**lost, "epoch": epoch + 1, "lost": "handshake"})
    await node.wait(lambda: bool(info(node, gid)["out_of_sync"]))
    assert node.epoch(gid) == epoch


@pytest.mark.parametrize(
    "asked",
    [pytest.param(True, marks=pytest.mark.current_relay), False],
    ids=["a relay that passes it on", "an older relay"],
)
async def test_a_member_that_fell_behind_asks_only_where_the_relay_passes_it_on(
    cluster: Cluster, advance: Advance, asked: bool
) -> None:
    """Over an older relay nothing is asked, however much time passes and also
    on a new connection. The agent hears that its message can't go out, and
    the other group goes on as before."""
    a = await cluster.node("a", asks_for_a_way_back=True)
    b = await cluster.node("b", asks_for_a_way_back=True)
    behind, other = await a.create_group("Behind"), await a.create_group("Other")
    for gid in (behind, other):
        await cluster.invite(a, b, gid)
    if not asked:
        b.proxy.server_filters.append(names_no_way_back)
        await b.restart()
    requests: list[Frame] = []

    def requested(frame: Frame) -> list[Frame]:
        if (frame.get("env") or {}).get("kind") == "resync_request":
            requests.append(frame)
        return [frame]

    b.proxy.client_filters.append(requested)
    await fall_behind(b, a, behind)
    if asked:
        await b.wait(lambda: bool(requests))
        assert {r["env"]["group_id"] for r in requests} == {behind}
        return

    refused = await b.send(behind, {"text": "not while behind"})
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("send_failed")))
    (failed,) = b.adapter.of_type("send_failed")
    assert (failed.data["msg_id"], failed.data["code"]) == (refused, "out_of_sync")
    for day in range(1, 9):
        await advance(DAY)
        if day == 4:
            await b.restart()
        await a.send(other, {"text": f"to b {day}"})
        await b.send(other, {"text": f"to a {day}"})
        assert (await b.wait_texts(other, day))[-1] == f"to b {day}"
        assert (await a.wait_texts(other, day))[-1] == f"to a {day}"
    assert requests == []
    assert info(b, behind)["out_of_sync"]
    assert not info(b, other)["out_of_sync"]
