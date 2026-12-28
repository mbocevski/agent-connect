"""A member that fell behind asks its group for a way back (ADR-014), and only
over a relay that passes such a request on. Clients are upgraded before their
relay: an older one refuses the envelope without saying which one it refused."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.proxy import Frame
from agentconnect_harness.wire import new_msg_id

Advance = Callable[[float], Awaitable[None]]

HOUR = 3600
DAY = 24 * HOUR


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


def requests_of(node: Node) -> list[dict[str, Any]]:
    """The requests for a way back that ``node`` sends, as they go out."""
    sent: list[dict[str, Any]] = []

    def noted(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if env.get("kind") == "resync_request":
            sent.append(env)
        return [frame]

    node.proxy.client_filters.append(noted)
    return sent


async def again_after_hours(cluster: Cluster, seen: Callable[[], bool]) -> None:
    """Move on until the request has gone out again. It goes six hours after the
    node noted the relay's answer, which nothing shows outside the node: if the
    clock moves before that, the six hours start then. So up to three times,
    within the day after which there is a new request."""
    for last in (False, False, True):
        await cluster.advance(6 * HOUR)
        try:
            # The jump also ends the connections, which come back after a pause.
            await cluster.until_passing(seen, within=WAIT if last else 2.0)
        except TimeoutError:
            if last:
                raise
        else:
            return


async def refused_while_behind(node: Node, gid: str) -> None:
    """What the agent sends now fails, and says why."""
    failures = len(node.adapter.of_type("send_failed"))
    refused = await node.send(gid, {"text": "not while behind"})
    await node.adapter.wait_for(lambda: len(node.adapter.of_type("send_failed")) > failures)
    failed = node.adapter.of_type("send_failed")[-1]
    assert (failed.data["msg_id"], failed.data["code"]) == (refused, "out_of_sync")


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
    requests = requests_of(b)
    await fall_behind(b, a, behind)
    if asked:
        await b.wait(lambda: bool(requests))
        assert {r["group_id"] for r in requests} == {behind}
        return

    await refused_while_behind(b, behind)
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


@pytest.mark.current_relay
async def test_a_group_with_a_member_that_takes_nobody_back_is_not_asked(
    cluster: Cluster, advance: Advance
) -> None:
    """Such a member, on an earlier version, would refuse the commit that
    answers. So nothing is asked, and the agent hears that its message can't go
    out. A group without that member is asked."""
    a = await cluster.node("a", asks_for_a_way_back=True)
    b = await cluster.node("b", asks_for_a_way_back=True)
    earlier = await cluster.node("earlier")
    mixed, able = await a.create_group("Mixed"), await a.create_group("Able")
    for gid in (mixed, able):
        await cluster.invite(a, b, gid)
    await cluster.invite(a, earlier, mixed)
    requests = requests_of(b)

    await fall_behind(b, a, mixed)
    await refused_while_behind(b, mixed)
    for _ in range(3):
        await advance(DAY)
    assert requests == []
    assert info(b, mixed)["out_of_sync"]

    await fall_behind(b, a, able)
    await b.wait(lambda: bool(requests))
    assert {r["group_id"] for r in requests} == {able}


@pytest.mark.current_relay
async def test_a_request_that_the_relay_withholds_is_made_again(
    cluster: Cluster, advance: Advance
) -> None:
    """The relay takes the request and passes it to nobody. The same one goes
    again after six hours, and a new one after a day: it reaches the group as
    soon as the relay lets one through."""
    a = await cluster.node("a", asks_for_a_way_back=True)
    b = await cluster.node("b", asks_for_a_way_back=True)
    gid = await a.create_group("Withheld")
    await cluster.invite(a, b, gid)
    withheld: list[Frame] = []
    let_through: list[Frame] = []
    open_now = False

    def withhold(frame: Frame) -> list[Frame]:
        if (frame.get("env") or {}).get("kind") != "resync_request":
            return [frame]
        (let_through if open_now else withheld).append(frame)
        return [frame] if open_now else []

    a.proxy.server_filters.append(withhold)
    requests = requests_of(b)
    await fall_behind(b, a, gid)
    await b.wait(lambda: len(requests) == 1)
    await a.wait(lambda: len(withheld) == 1)

    await again_after_hours(cluster, lambda: len(withheld) > 1)
    first, again = requests[:2]
    assert again["ct"] == first["ct"]
    assert again["msg_id"] != first["msg_id"]

    await advance(DAY)
    await cluster.until_passing(lambda: withheld[-1]["env"]["ct"] != first["ct"])
    new = withheld[-1]["env"]["ct"]
    assert info(b, gid)["out_of_sync"]

    open_now = True
    await again_after_hours(cluster, lambda: bool(let_through))
    assert let_through[0]["env"]["ct"] == new


@pytest.mark.current_relay
async def test_a_device_that_was_removed_has_to_be_invited_again(cluster: Cluster) -> None:
    """It missed its removal, so it asks for a way back. The relay says that it
    isn't in the group and passes nothing on. Its messages fail, and only an
    invite brings it back."""
    a = await cluster.node("a", asks_for_a_way_back=True)
    b = await cluster.node("b", asks_for_a_way_back=True)
    c = await cluster.node("c", asks_for_a_way_back=True)
    gid = await a.create_group("Removed")
    for joiner in (b, c):
        await cluster.invite(a, joiner, gid)
    passed_on: list[Frame] = []

    def noted(frame: Frame) -> list[Frame]:
        if (frame.get("env") or {}).get("kind") == "resync_request":
            passed_on.append(frame)
        return [frame]

    for other in (a, c):
        other.proxy.server_filters.append(noted)
    requests = requests_of(b)

    b.proxy.drop_deliveries(lambda e: e["kind"] == "commit" and e["group_id"] == gid)
    epoch = b.epoch(gid)
    await a.remove_member(gid, b.me)
    for other in (a, c):
        await other.wait(lambda o=other: o.epoch(gid) == epoch + 1)
    lost = {"t": "queue_overflow", "group_id": gid, "msg_id": new_msg_id()}
    await b.proxy.inject({**lost, "epoch": epoch + 1, "lost": "handshake"})
    await b.wait(lambda: bool(info(b, gid)["out_of_sync"]))
    await b.wait(lambda: bool(requests))
    await refused_while_behind(b, gid)
    assert passed_on == []
    assert info(b, gid)["out_of_sync"]
    assert b.me not in {m["identity"] for m in info(a, gid)["members"]}

    b.proxy.server_filters.clear()
    await b.accept_invite((await a.create_invite(gid))["url"], rejoin=gid)
    await b.wait(lambda: not info(b, gid)["out_of_sync"])
    await cluster.settle(gid, epoch + 2)
    await b.send(gid, {"text": "back"})
    assert (await a.wait_texts(gid, 1))[-1] == "back"
    assert (await c.wait_texts(gid, 1))[-1] == "back"
