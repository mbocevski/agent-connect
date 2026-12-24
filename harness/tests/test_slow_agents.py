"""An agent that takes longer over a message than ``sdk.handler_timeout_secs``:
that limit is for the SDK's handlers and for events. A webhook has
``webhook.timeout_secs``, and a local A2A agent answers when it is done, so
neither is cut off and given the message again. A stop still ends a delivery
under way, and the message isn't lost."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import override

import httpx
import pytest
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import Message, Part, Role

from agentconnect.a2a_adapter import A2AAdapter, convert
from agentconnect.adapter import Adapter, Delivery, Sender
from agentconnect.clock import Clock
from agentconnect.config import Config
from agentconnect.webhook import WebhookAdapter
from agentconnect_harness.a2a_agents import AgentServer, a2a_node, a2a_of
from agentconnect_harness.cluster import WAIT, Cluster, advance_until

LIMIT = 10
#: Real seconds a stop may take here; it has nothing to wait for.
STOP = 5


async def _long_past_the_limit(cluster: Cluster, again: Callable[[], bool]) -> None:
    """Four times the limit, or until the message comes ``again``. Each step
    gives the node's own timers time to act."""
    waited = 0.0

    async def advance(seconds: float) -> None:
        nonlocal waited
        waited += seconds
        await cluster.advance(seconds)

    await advance_until(advance, LIMIT, lambda: again() or waited >= 4 * LIMIT)


async def test_a_slow_webhook_gets_a_message_once_unless_stopped(cluster: Cluster) -> None:
    asked: list[bytes] = []
    first, done = asyncio.Event(), asyncio.Event()

    async def receiver(request: httpx.Request) -> httpx.Response:
        if b'"message"' in request.content:
            asked.append(request.content)
            first.set()
            await done.wait()
        return httpx.Response(204)

    def make(_config: Config, clock: Clock) -> list[Adapter]:
        transport = httpx.MockTransport(receiver)
        return [WebhookAdapter("http://127.0.0.1:9/", "s", clock, transport=transport)]

    a = await cluster.hosted("a", host="daemon")
    b = await cluster.hosted(
        "b", default_adapter="webhook", make_adapters=make, sdk_handler_timeout=LIMIT
    )
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    await a.send(gid, {"text": "take your time"}, to=[b.me])
    await asyncio.wait_for(first.wait(), WAIT)
    await _long_past_the_limit(cluster, lambda: len(asked) > 1)
    # A stop ends it, after the 5 s the node gives a delivery to finish, which
    # pass at once on the test's clock. The message wasn't answered, so it
    # comes again after the start.
    await asyncio.wait_for(b.stop(), STOP)
    assert len(asked) == 1
    done.set()
    first.clear()
    await b.start()
    await asyncio.wait_for(first.wait(), WAIT)
    await b.idle()
    assert len(asked) == 2
    assert len({json.loads(body)["msg_id"] for body in asked}) == 1


class Slow(AgentExecutor):
    def __init__(self) -> None:
        self.asked: list[str] = []
        self.first, self.done = asyncio.Event(), asyncio.Event()

    @override
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        assert context.message is not None
        self.asked.append(context.message.message_id)
        self.first.set()
        await self.done.wait()
        reply = Message(role=Role.ROLE_AGENT, message_id="r1", parts=[Part(text="done")])
        await event_queue.enqueue_event(reply)

    @override
    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise NotImplementedError


async def test_a_slow_a2a_agent_gets_a_message_once_unless_stopped(cluster: Cluster) -> None:
    executor = Slow()
    agent = AgentServer(executor, "slow")
    await agent.start()
    try:
        a = await cluster.hosted("a", host="daemon")
        b = await a2a_node(cluster, "b", agent, sdk_handler_timeout=LIMIT)
        gid = await a.create_group("Trip", "Plan the offsite")
        await a.idle()
        await cluster.invite(a, b, gid)
        asked = Message(role=Role.ROLE_USER, message_id="m1", parts=[Part(text="take your time")])
        await a.send(gid, convert.to_json(asked), to=[b.me])
        await asyncio.wait_for(executor.first.wait(), WAIT)
        await _long_past_the_limit(cluster, lambda: len(executor.asked) > 1)
        await asyncio.wait_for(b.stop(), STOP)
        assert len(executor.asked) == 1
        executor.done.set()
        await b.start()
        await a.adapter.wait_for(
            lambda: any(d.kind == "a2a.message" for d in a.adapter.deliveries), WAIT
        )
        # The same id, by which the agent can tell that it is a repeat.
        assert len(executor.asked) == 2
        assert len(set(executor.asked)) == 1
    finally:
        executor.done.set()
        await agent.stop()


def _stopping(adapter: A2AAdapter, group: str, sender: str) -> Callable[[], bool]:
    """Whether the adapter's node stops: it refuses its check from then on."""
    never = Delivery(
        group, "never", "", {}, Sender(sender, "00", None, False), [], False, "", {}, "", 0, {}
    )

    def refused() -> bool:
        assert adapter._deliverable is not None
        try:
            adapter._deliverable(never)
        except RuntimeError:
            return True
        return False

    return refused


@pytest.mark.hosts("daemon")
async def test_an_a2a_agents_answer_while_the_node_stops_reaches_the_group_once(
    cluster: Cluster,
) -> None:
    """The stop lets the call to the agent end, and the message is done then:
    the answer goes out after the next start, and the agent isn't asked
    again."""
    executor = Slow()
    agent = AgentServer(executor, "slow")
    await agent.start()
    try:
        a = await cluster.hosted("a", host="daemon")
        b = await a2a_node(cluster, "b", agent)
        gid = await a.create_group("Trip", "Plan the offsite")
        await a.idle()
        await cluster.invite(a, b, gid)
        asked = Message(role=Role.ROLE_USER, message_id="m1", parts=[Part(text="which day?")])
        await a.send(gid, convert.to_json(asked), to=[b.me])
        await asyncio.wait_for(executor.first.wait(), WAIT)
        adapter = a2a_of(b)
        stopping = asyncio.ensure_future(b.stop())
        await advance_until(lambda _s: asyncio.sleep(0), 0, _stopping(adapter, gid, a.me))
        assert not stopping.done()
        executor.done.set()
        await asyncio.wait_for(stopping, STOP)
        await b.start()
        # An answer that came twice would be there before the next one.
        again = Message(role=Role.ROLE_USER, message_id="m2", parts=[Part(text="when?")])
        await a.send(gid, convert.to_json(again), to=[b.me])

        def answers() -> int:
            return len([d for d in a.adapter.deliveries if d.kind == "a2a.message"])

        await a.adapter.wait_for(lambda: answers() >= 2, WAIT)
        assert answers() == 2
        assert len(executor.asked) == len(set(executor.asked)) == 2
    finally:
        executor.done.set()
        await agent.stop()
