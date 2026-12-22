"""An SDK agent whose handler still runs as its embedded node stops."""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until
from agentconnect_sdk import AgentConnect, AgentConnectError, Group, Message

pytestmark = pytest.mark.hosts("embedded")


class Agent:
    """Answers each message, before or after it waits to be released."""

    def __init__(self, *, answers_first: bool) -> None:
        self.answers_first = answers_first
        self.asked: list[str] = []
        self.refused: list[str] = []
        self.waits, self.go = asyncio.Event(), asyncio.Event()

    async def handle(self, msg: Message, group: Group) -> None:
        self.asked.append(msg.msg_id)
        if self.answers_first:
            await self._answer(msg, group)
        self.waits.set()
        await self.go.wait()
        if not self.answers_first:
            await self._answer(msg, group)

    async def _answer(self, msg: Message, group: Group) -> None:
        try:
            await group.reply(msg, f"re: {msg.raw_text}")
        except (AgentConnectError, RuntimeError) as e:
            self.refused.append(repr(e))
            raise


async def _refuses(sdk: AgentConnect) -> None:
    """The node's stop is under way: it takes no further calls."""
    async with asyncio.timeout(WAIT):
        with contextlib.suppress(AgentConnectError, RuntimeError):
            while True:
                await sdk.status()
                await asyncio.sleep(0)


async def _asked_and_stopped(
    cluster: Cluster, agent: Agent, *, released: bool
) -> tuple[Node, Node, str]:
    """The agent has a message as its node stops, and gets it again after the
    next start; with ``released``, its handler goes on during the stop."""
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b")
    assert b.sdk is not None
    b.sdk.on_message(agent.handle)
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    await a.send(gid, {"text": "which day?"}, to=[b.me])
    await asyncio.wait_for(agent.waits.wait(), WAIT)
    if agent.answers_first:
        assert await a.wait_texts(gid, 1) == ["re: which day?"]
    stopping = asyncio.ensure_future(b.stop())
    await _refuses(b.sdk)
    assert not stopping.done()
    if released:
        agent.go.set()
    await asyncio.wait_for(stopping, WAIT)
    agent.go.set()
    # Kept back until the new client has the handler.
    b.adapter.retry_next = 1
    await b.start()
    assert b.sdk is not None
    b.sdk.on_message(agent.handle)
    await b.adapter.wait_for(lambda: b.adapter.retry_next == 0, WAIT)
    await advance_until(cluster.advance, 1, lambda: len(agent.asked) == 2)
    assert agent.asked[0] == agent.asked[1]
    # Whatever came twice would be there before the next answer.
    await a.send(gid, {"text": "when?"}, to=[b.me])
    await a.adapter.wait_for(lambda: "re: when?" in a.adapter.texts(gid), WAIT)
    return a, b, gid


async def test_an_answer_refused_while_the_node_stops_comes_once_after_the_next_start(
    cluster: Cluster,
) -> None:
    agent = Agent(answers_first=False)
    a, _, gid = await _asked_and_stopped(cluster, agent, released=True)
    assert len(agent.refused) == 1
    assert a.adapter.texts(gid) == ["re: which day?", "re: when?"]


async def test_a_handler_that_answered_but_didnt_finish_answers_again(cluster: Cluster) -> None:
    """At least once: only a handler that finished isn't run again."""
    agent = Agent(answers_first=True)
    a, _, gid = await _asked_and_stopped(cluster, agent, released=False)
    assert agent.refused == []
    assert a.adapter.texts(gid) == ["re: which day?", "re: which day?", "re: when?"]
