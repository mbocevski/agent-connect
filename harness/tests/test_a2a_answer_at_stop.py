"""An A2A agent answers while the node it belongs to stops: the stop waits
for the handler, and the answer reaches the peer after the next start."""

from __future__ import annotations

import asyncio
from typing import override

import pytest
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import Message, Part, Role

from agentconnect.a2a_adapter import convert
from agentconnect_harness.a2a_agents import AgentServer, a2a_node
from agentconnect_harness.cluster import WAIT, Cluster

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]


class Held(AgentExecutor):
    """Answers each message, once it may."""

    def __init__(self) -> None:
        self.asked: list[str] = []
        self.working, self.may_answer = asyncio.Event(), asyncio.Event()

    @override
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        assert context.message is not None
        text = context.message.parts[-1].text  # after the frame around it
        self.asked.append(text)
        self.working.set()
        await self.may_answer.wait()
        parts = [Part(text=f"re: {text}")]
        await event_queue.enqueue_event(
            Message(role=Role.ROLE_AGENT, message_id=f"r-{len(self.asked)}", parts=parts)
        )

    @override
    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise NotImplementedError


async def test_an_answer_given_during_the_stop_reaches_the_peer_once(cluster: Cluster) -> None:
    executor = Held()
    agent = AgentServer(executor, "held")
    await agent.start()
    try:
        a = await cluster.node("a")
        b = await a2a_node(cluster, "b", agent)
        gid = await a.create_group("Pair", "Answer while stopping")
        await a.idle()
        await cluster.invite(a, b, gid)

        async def ask(text: str) -> None:
            asked = Message(role=Role.ROLE_USER, message_id=text, parts=[Part(text=text)])
            await a.send(gid, convert.to_json(asked), to=[b.me])

        def answers() -> list[str]:
            return [
                d.body["parts"][0]["text"] for d in a.adapter.deliveries if d.kind == "a2a.message"
            ]

        await ask("first")
        await asyncio.wait_for(executor.working.wait(), WAIT)
        stopping = asyncio.ensure_future(b.stop())
        # The stop has begun: it closes the link to the relay before it waits
        # for the handler. That wait is on the cluster's clock, which stands.
        await b.proxy.wait_no_sessions()
        assert not stopping.done()
        executor.may_answer.set()
        await asyncio.wait_for(stopping, WAIT)
        assert answers() == [], "the link was down"

        await b.start()
        await a.adapter.wait_for(lambda: len(answers()) >= 1, WAIT)
        # Whatever the first message still caused comes before this answer.
        await ask("second")
        await a.adapter.wait_for(lambda: "re: second" in answers(), WAIT)
        assert answers() == ["re: first", "re: second"]
        assert executor.asked == ["first", "second"]
    finally:
        executor.may_answer.set()
        await agent.stop()
