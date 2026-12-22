"""One peer's A2A tasks that never end, end to end on both runtimes: another
group's message still reaches the local agent, and the node stops at once."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from a2a.types import Message, Part, Role

from agentconnect.a2a_adapter import convert
from agentconnect.a2a_adapter.open_tasks import PER_PEER
from agentconnect_harness.a2a_agents import AgentServer, ScriptedExecutor, a2a_node, a2a_of
from agentconnect_harness.cluster import WAIT, Cluster

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("daemon", "rust")]

#: More than the connections an HTTP client opens to one agent by default.
MANY = 101
#: Seconds of the nodes' clock between two messages, within the send limits.
APART = 15
#: Real seconds a stop may take here; it has nothing to wait for.
STOP = 10


def body(text: str) -> dict[str, Any]:
    msg = Message(role=Role.ROLE_USER, message_id=f"m-{text}", parts=[Part(text=text)])
    return convert.to_json(msg)


async def test_a_peers_unfinished_tasks_dont_keep_the_agent_from_another_group(
    cluster: Cluster,
) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        a = await cluster.node("a", host="daemon")
        c = await cluster.node("c", host="daemon")
        b = await a2a_node(cluster, "b", agent)
        busy = await a.create_group("One", "Long tasks")
        other = await c.create_group("Two", "Short questions")
        await a.idle()
        await c.idle()
        await cluster.invite(a, b, busy)
        await cluster.invite(c, b, other)
        for i in range(MANY):
            await a.send(busy, body(f"wait {i}"), to=[b.me])
            await cluster.advance(APART)
        # One waits, or with no limit the agent has all a client connects for.
        waiting = a2a_of(b)._open._waiting
        await cluster.until_passing(
            lambda: bool(waiting) or len(executor.received) >= MANY - 1, WAIT
        )

        def texts() -> list[str]:
            return [s.message.parts[-1].text for s in executor.received]

        await c.send(other, body("hello"), to=[b.me])
        await cluster.until_passing(lambda: "hello" in texts(), WAIT)
        assert texts() == [*(f"wait {i}" for i in range(PER_PEER)), "hello"]
        await asyncio.wait_for(b.stop(), STOP)
    finally:
        await agent.stop()


@pytest.mark.parametrize("way", ["removed", "leaves", "the node leaves"])
async def test_a_group_the_agent_is_stuck_in_has_a_way_out(cluster: Cluster, way: str) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        a = await cluster.node("a", host="daemon")
        c = await cluster.node("c", host="daemon")
        b = await a2a_node(cluster, "b", agent)
        owner = c if way == "the node leaves" else b
        gid = await owner.create_group("Stuck", "Long tasks")
        await owner.idle()
        for node in (a, b, c):
            if node is not owner:
                await cluster.invite(owner, node, gid)
        adapter = a2a_of(b)
        for i in range(PER_PEER + 3):
            await a.send(gid, body(f"wait {i}"), to=[b.me])
        await cluster.until_passing(lambda: bool(adapter._open._waiting), WAIT)
        await c.send(gid, body("hello"), to=[b.me])
        if way == "removed":
            await b.remove_member(gid, a.me)
        elif way == "leaves":
            await a.leave(gid)
        else:
            await b.leave(gid)
        # Nothing of theirs is open, waits or holds a connection any more.
        await cluster.until_passing(lambda: not adapter._open._counted, WAIT)
        if way != "the node leaves":
            await cluster.until_passing(
                lambda: executor.received[-1].message.parts[-1].text == "hello", WAIT
            )
        assert len(executor.received) == PER_PEER + (way != "the node leaves")
        assert not adapter._open._waiting
        assert not adapter._running
    finally:
        await agent.stop()
