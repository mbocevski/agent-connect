"""One peer's A2A tasks that never end, end to end: another group's
message still reaches the local agent, and the node stops at once."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from a2a.types import Message, Part, Role

from agentconnect.a2a_adapter import A2AAdapter, convert
from agentconnect.a2a_adapter import open_tasks as open_tasks_module
from agentconnect.a2a_adapter.open_tasks import PER_PEER
from agentconnect.adapter import Delivery, DeliveryResult, GroupView
from agentconnect_harness.a2a_agents import AgentServer, ScriptedExecutor, a2a_node, a2a_of
from agentconnect_harness.cluster import WAIT, Cluster, advance_until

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
        a = await cluster.node("a")
        c = await cluster.node("c")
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
        # The relay counts its limit in real time, so it may throttle the burst.
        # Each refusal in a row doubles the sender's pause, on the clock, and
        # the steps above bring them close together: only long steps end it.
        await advance_until(
            cluster.advance, APART, lambda: bool(waiting) or len(executor.received) >= MANY - 1
        )

        def texts() -> list[str]:
            return [s.message.parts[-1].text for s in executor.received]

        await c.send(other, body("hello"), to=[b.me])
        await advance_until(cluster.advance, APART, lambda: "hello" in texts())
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
        a = await cluster.node("a")
        c = await cluster.node("c")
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
        # All sent, the tasks' two updates each too: with a leave on its way
        # no message can be sealed.
        await c.idle()
        await cluster.until_passing(
            lambda: sum(d.kind == "a2a.task_status" for d in a.adapter.deliveries) >= 2 * PER_PEER,
            WAIT,
        )
        await b.idle()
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
        if way != "the node leaves":
            # The audit says what the policy let through, also of the dropped.
            rows = [r for r in b.audit() if (r["sender"], r["kind"]) == (a.me, "a2a.message")]
            assert [r["decision"] for r in rows] == ["deliver"] * (PER_PEER + 3)
        assert not adapter._open._waiting
        # What is left is the answer to "hello", on its way to the group.
        await cluster.until_passing(lambda: not adapter._running, WAIT)
    finally:
        await agent.stop()


@pytest.mark.parametrize("way", ["removed", "leaves"])
async def test_a_members_last_message_arrives_though_it_is_gone(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, way: str
) -> None:
    executor, go = ScriptedExecutor(), asyncio.Event()
    answers = executor.execute

    async def thinks(context: Any, queue: Any) -> None:
        if context.message.parts[-1].text == "think":
            executor.record(context)
            await go.wait()
        await answers(context, queue)

    monkeypatch.setattr(executor, "execute", thinks)
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        a = await cluster.node("a")
        c = await cluster.node("c")
        b = await a2a_node(cluster, "b", agent)
        gid = await b.create_group("Group", "One thing after another")
        await b.idle()
        await cluster.invite(b, a, gid)
        await cluster.invite(b, c, gid)
        await a.send(gid, body("think"), to=[b.me])
        await cluster.until_passing(lambda: bool(executor.received), WAIT)
        await c.send(gid, body("the result"), to=[b.me])
        await c.idle()
        if way == "removed":
            await b.remove_member(gid, c.me)
        else:
            await c.leave(gid)
        open_tasks = a2a_of(b)._open
        await cluster.until_passing(lambda: open_tasks.departed(gid, c.me), WAIT)
        go.set()
        await cluster.until_passing(
            lambda: executor.received[-1].message.parts[-1].text == "the result", WAIT
        )
    finally:
        go.set()
        await agent.stop()


async def test_a_member_that_went_before_a_restart_holds_nobody_up_after_it(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    executor, stop = ScriptedExecutor(), asyncio.Event()
    answers = executor.execute

    async def never(context: Any, queue: Any) -> None:
        if context.message.parts[-1].text.startswith("never"):
            executor.record(context)
            await stop.wait()
        await answers(context, queue)

    monkeypatch.setattr(executor, "execute", never)
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        a = await cluster.node("a")
        c = await cluster.node("c")
        b = await a2a_node(cluster, "b", agent)
        gid = await b.create_group("Group", "Gone before a restart")
        await b.idle()
        await cluster.invite(b, a, gid)
        await cluster.invite(b, c, gid)
        for i in range(3):
            await c.send(gid, body(f"never {i}"), to=[b.me])
        await cluster.until_passing(lambda: bool(executor.received), WAIT)
        await c.idle()
        await c.leave(gid)
        await cluster.until_passing(lambda: a2a_of(b)._open.departed(gid, c.me), WAIT)
        await b.stop()
        monkeypatch.setattr(open_tasks_module, "GONE_SECS", 0.2)
        await b.start()
        await a.send(gid, body("hello"), to=[b.me])
        await cluster.until_passing(
            lambda: executor.received[-1].message.parts[-1].text == "hello", WAIT
        )
    finally:
        stop.set()
        await agent.stop()


def hold_last(adapter: A2AAdapter) -> asyncio.Event:
    """Keeps the last ``wait`` from ``adapter`` until the event is set."""
    trigger, released = adapter._trigger, asyncio.Event()

    async def held(group: GroupView, d: Delivery) -> DeliveryResult:
        if d.body["parts"][-1]["text"] == f"wait {PER_PEER + 2}":
            await released.wait()
        return await trigger(group, d)

    adapter._trigger = held
    return released


@pytest.mark.parametrize("late", [False, True])
async def test_what_a_member_sends_after_its_return_arrives(cluster: Cluster, late: bool) -> None:
    """And nothing more of what it had sent before, also if that is handed over
    only after the return."""
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        c = await cluster.node("c")
        b = await a2a_node(cluster, "b", agent)
        gid = await b.create_group("Group", "Gone and back")

        def status() -> str:
            return str((c.group_info(gid) or {}).get("status"))

        await b.idle()
        await cluster.invite(b, c, gid)
        released = hold_last(a2a_of(b)) if late else asyncio.Event()
        for i in range(PER_PEER + 3):
            await c.send(gid, body(f"wait {i}"), to=[b.me])
        open_tasks = a2a_of(b)._open
        await cluster.until_passing(lambda: bool(open_tasks._waiting), WAIT)
        await b.remove_member(gid, c.me)
        await cluster.until_passing(lambda: status() == "removed", WAIT)
        await cluster.until_passing(lambda: open_tasks.gone(gid, c.me), WAIT)
        epoch = b.epoch(gid)
        await c.accept_invite((await b.create_invite(gid))["url"], rejoin=gid)
        await c.wait(lambda: status() == "active")
        await cluster.settle(gid, epoch + 1)
        released.set()
        await c.send(gid, body("wait after the return"), to=[b.me])
        await cluster.until_passing(
            lambda: executor.received[-1].message.parts[-1].text == "wait after the return", WAIT
        )
        # And as a member's: its task stays open.
        assert not open_tasks.departed(gid, c.me)
        try:
            await cluster.until_passing(lambda: len(open_tasks._counted) == 1, WAIT)
        except TimeoutError as e:  # say which messages the agent holds
            got = [r.message.parts[-1].text for r in executor.received]
            msg = f"{len(open_tasks._counted)} open, {len(open_tasks._waiting)} waiting; got {got}"
            raise AssertionError(msg) from e
        assert len(executor.received) == PER_PEER + 1
    finally:
        await agent.stop()


async def test_what_came_before_this_nodes_own_return_stays_dropped(cluster: Cluster) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "tasks")
    await agent.start()
    try:
        a = await cluster.node("a")
        b = await a2a_node(cluster, "b", agent)
        gid = await a.create_group("Group", "The agent is gone and back")

        def status() -> str:
            return str((b.group_info(gid) or {}).get("status"))

        await a.idle()
        await cluster.invite(a, b, gid)
        released = hold_last(a2a_of(b))
        for i in range(PER_PEER + 3):
            await a.send(gid, body(f"wait {i}"), to=[b.me])
        open_tasks = a2a_of(b)._open
        await cluster.until_passing(lambda: bool(open_tasks._waiting), WAIT)
        await a.remove_member(gid, b.me)
        await cluster.until_passing(lambda: status() == "removed", WAIT)
        await cluster.until_passing(lambda: open_tasks.gone(gid, a.me), WAIT)
        epoch = a.epoch(gid)
        await b.accept_invite((await a.create_invite(gid))["url"], rejoin=gid)
        await b.wait(lambda: status() == "active")
        await cluster.settle(gid, epoch + 1)
        released.set()
        await a.send(gid, body("wait after the return"), to=[b.me])
        await cluster.until_passing(
            lambda: executor.received[-1].message.parts[-1].text == "wait after the return", WAIT
        )
        await cluster.until_passing(lambda: len(open_tasks._counted) == 1, WAIT)
        assert len(executor.received) == PER_PEER + 1
    finally:
        await agent.stop()
