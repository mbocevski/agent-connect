"""An instance's own key in a group (SPEC 3.1) is looked at from the moment that
the group is there, also on a node that stays connected and hears nothing: its
daily renewal has nothing else that would begin it."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until

Advance = Callable[[float], Awaitable[None]]
GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]

HOUR = 3600

pytestmark = pytest.mark.hosts("rust")


def own_key(n: Node, gid: str) -> dict[str, Any] | None:
    held = n.group_info(gid)
    assert held is not None
    key: dict[str, Any] | None = held["own_key"]
    return key


async def test_a_new_groups_key_is_looked_at_at_once(cluster: Cluster) -> None:
    a = await cluster.node("creator")
    await a.idle()
    gid = await a.create_group("Quiet", "")
    await a.wait(lambda: own_key(a, gid) is not None)


async def test_a_joiners_key_is_looked_at_at_once(cluster: Cluster) -> None:
    a, b = await cluster.node("creator"), await cluster.node("joiner")
    gid = await a.create_group("Quiet", "")
    await cluster.invite(a, b, gid)
    await b.wait(lambda: own_key(b, gid) is not None)


async def test_an_owners_second_device_renews_its_key_with_nobody_else_online(
    cluster: Cluster, advance: Advance
) -> None:
    """It is in charge from its join on, and no commit comes to begin with."""
    a1 = await cluster.node("owner")
    gid = await a1.create_group("Quiet", "")
    await a1.idle()
    a2 = await cluster.node("replica", identity_of=a1)
    await cluster.invite(a1, a2, gid)
    epoch = a2.epoch(gid)
    joined = cluster.clock.now().timestamp()
    await a1.stop()
    await advance_until(advance, 2 * HOUR, lambda: a2.epoch(gid) > epoch)
    # Due after 22 hours at the latest, and up to an hour later if it couldn't go
    # out then.
    assert cluster.clock.now().timestamp() - joined <= 26 * HOUR
