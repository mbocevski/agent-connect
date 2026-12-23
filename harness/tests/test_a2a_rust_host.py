"""The A2A adapter on the Rust node, end to end: a local A2A agent answers a
group and a local A2A client asks one, with what the adapter keeps (context,
tasks, the seen set) in the node's store."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast, override

import httpx
import pytest
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import Message, Part, Role, SendMessageRequest

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions, convert
from agentconnect.adapter import Delivery
from agentconnect_harness.a2a_agents import (
    AgentServer,
    HelloWorldExecutor,
    ScriptedExecutor,
    a2a_node,
    a2a_of,
)
from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until, converged, on_the_store
from agentconnect_harness.crash import arm, fired, until
from agentconnect_harness.rust_node import RustNode
from agentconnect_harness.twin import dump

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]


def body(text: str, task_id: str = "") -> dict[str, Any]:
    msg = Message(role=Role.ROLE_USER, message_id=f"m-{text}", parts=[Part(text=text)])
    if task_id:
        msg.task_id = task_id
    return convert.to_json(msg)


def of_kind(node: Node, sender: Node, kind: str) -> list[Delivery]:
    return [d for d in node.adapter.deliveries if d.sender.identity == sender.me and d.kind == kind]


async def wait_kind(node: Node, sender: Node, kind: str, n: int = 1) -> list[Delivery]:
    await node.adapter.wait_for(lambda: len(of_kind(node, sender, kind)) >= n, WAIT)
    return of_kind(node, sender, kind)


async def states(node: Node, sender: Node, state: str) -> list[Delivery]:
    def found() -> list[Delivery]:
        return [
            d
            for d in of_kind(node, sender, "a2a.task_status")
            if d.body["status"]["state"] == state
        ]

    await node.adapter.wait_for(lambda: bool(found()), WAIT)
    return found()


async def with_agent(cluster: Cluster, agent: AgentServer) -> tuple[Node, Node, str]:
    """``a``, and ``b``, whose node serves ``agent``. ``a`` records through an
    adapter: a delivery queue is given no agent cards."""
    a = await cluster.node("a", python_adapter=True)
    b = await a2a_node(cluster, "b", agent)
    assert isinstance(b, RustNode)
    gid = await a.create_group("Pair", "Exercise the A2A adapter")
    await a.idle()
    await cluster.invite(a, b, gid)
    return a, b, gid


async def test_a_local_agent_answers_a_group_through_the_rust_node(cluster: Cluster) -> None:
    executor = HelloWorldExecutor()
    agent = AgentServer(executor, "helloworld")
    await agent.start()
    try:
        a, b, gid = await with_agent(cluster, agent)
        (card,) = await wait_kind(a, b, "a2a.agent_card")
        assert card.body["name"] == "helloworld"
        await a.send(gid, body("hi there"))
        (seen,) = await executor.wait_for(1)
        meta = convert.to_json(seen.message)["metadata"]
        assert (seen.context_id, meta["sender"]["identity"], meta["untrusted"]) == (gid, a.me, True)
        assert seen.message.parts[-1].text == "hi there"
        (reply,) = await wait_kind(a, b, "a2a.message")
        assert reply.body["parts"] == [{"text": "Hello World"}]
        assert reply.inner["reply_to"] == [meta["msg_id"]]
    finally:
        await agent.stop()


async def test_context_goes_with_the_next_call_and_only_that_one(cluster: Cluster) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "bee")
    await agent.start()
    try:
        a, b, gid = await with_agent(cluster, agent)
        c = await cluster.node("c")
        await cluster.invite(a, c, gid)
        await a.send(gid, body("for c only"), to=[c.me])
        await a.send(gid, body("echo one"), to=[b.me])
        await a.send(gid, body("echo two"), to=[b.me])
        first, second = await executor.wait_for(2)
        context = convert.to_json(first.message)["metadata"]["context_messages"]
        assert [m["parts"][-1]["text"] for m in context] == ["for c only"]
        assert context[0]["sender"] == a.me
        assert "context_messages" not in convert.to_json(second.message)["metadata"]
    finally:
        await agent.stop()


async def test_an_adapter_reads_only_the_context_it_kept(cluster: Cluster) -> None:
    """Two A2A adapters on one node, as with a restricted tier: the group's
    messages are kept for the one it delivers to, and the other reads none."""
    a = await cluster.node("a")
    b = await cluster.node(
        "b",
        default_adapter="a2a",
        make_adapters=lambda _config, _clock: [
            A2AAdapter(A2AOptions(local_agent_url="http://127.0.0.1:1/", facade_port=None), name)
            for name in ("a2a", "other-a2a")
        ],
    )
    c = await cluster.node("c")
    gid = await a.create_group("Trio", "Exercise the A2A adapter")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    await a.send(gid, body("for c only"), to=[c.me])
    assert isinstance(b, RustNode)
    one, other = (cast("A2AAdapter", b.extra[n])._context for n in ("a2a", "other-a2a"))
    await b.wait(lambda: bool(one.entries(gid)))
    assert [e["parts"][-1]["text"] for e in one.entries(gid)] == ["for c only"]
    assert other.entries(gid) == []
    other.forget(gid)
    assert len(one.entries(gid)) == 1


async def test_a_card_loaded_after_the_start_reaches_the_peers(
    cluster: Cluster, sockdir: Path
) -> None:
    """The local agent is down while the node starts. The adapter fetches its
    card on joining a group and tells the node, whose next new member gets
    it: the node read the adapter's capabilities once, without a card."""
    # On a socket: its address is the same before it runs.
    agent = AgentServer(HelloWorldExecutor(), "late", uds=sockdir / "agent.sock")
    agent.url = "http://localhost/"
    a = await cluster.node("a")
    b = await a2a_node(cluster, "b", agent)
    assert a2a_of(b).capabilities().agent_card is None
    await agent.start()
    try:
        gid = await a.create_group("Pair", "Exercise the A2A adapter")
        await a.idle()
        await cluster.invite(a, b, gid)
        await b.wait(lambda: a2a_of(b).capabilities().agent_card is not None)
        c = await cluster.node("c", python_adapter=True)
        await cluster.invite(a, c, gid)
        (card,) = await wait_kind(c, b, "a2a.agent_card")
        assert card.body["name"] == "late"
    finally:
        await agent.stop()


async def test_the_requester_cancels_a_task_after_the_node_started_again(cluster: Cluster) -> None:
    """The task map is in the node's store: a new adapter, on the node started
    again, still knows whose task it is."""
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "waiter")
    await agent.start()
    try:
        a, b, gid = await with_agent(cluster, agent)
        await a.send(gid, body("wait for it"), to=[b.me])
        (working,) = await states(a, b, "TASK_STATE_WORKING")
        task_id = working.body["taskId"]
        before = a2a_of(b)
        await b.stop()
        await b.start()
        assert a2a_of(b) is not before
        cancel = convert.cancel_body(task_id)
        assert isinstance(a, RustNode)
        ask = {"body": cancel, "to": [b.me], "kind": "a2a.task_cancel"}
        await a.api("POST", f"/v0/groups/{gid}/messages", ask, scope="agent")
        await b.wait(lambda: executor.canceled == [task_id])
    finally:
        await agent.stop()


async def test_a_local_client_asks_a_group_through_the_rust_node(cluster: Cluster) -> None:
    """The facade: a local A2A client's request goes out as the node's, and
    the member it asked answers it."""
    agent = AgentServer(ScriptedExecutor(), "scripted")
    await agent.start()
    try:
        b = await a2a_node(cluster, "b", agent)
        a = await a2a_node(cluster, "a", facade=True)
        gid = await b.create_group("Pair", "Ask the other agent")
        await b.idle()
        await cluster.invite(b, a, gid)
        adapter = a2a_of(a)
        await a.wait(lambda: b.me in adapter.peer_cards(gid))
        facade = adapter.facade
        assert facade is not None
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {adapter.facade_token}"}, timeout=WAIT
        ) as http:
            card = await A2ACardResolver(http, facade.url(gid, None)).get_agent_card()
            client = ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card)
            ask = Message(role=Role.ROLE_USER, message_id="u1", parts=[Part(text="echo hello")])
            answers = [r async for r in client.send_message(SendMessageRequest(message=ask))]
        (reply,) = answers
        assert reply.message.parts[0].text.endswith("echo hello")
        assert cast("Any", reply.message.metadata)["sender"] == b.me
    finally:
        await agent.stop()


#: The node's limit on the SDK's handlers, in seconds of its clock.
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
        a = await cluster.node("a")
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


def connected_by_a_rule(node: Node, gid: str, peer: Node) -> None:
    """Record in the stopped ``node`` that a rule of its human pinned
    ``peer`` and connected it: only the separate-user mode makes such a rule
    over the API."""
    now = str(int(node.clock.now().timestamp()))
    caps = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}
    pins = {"entries": [{"identity": peer.me, "label": None}]}
    on_the_store(
        node,
        "INSERT INTO trust_rules VALUES ('pinned', 'pinned', 1, ?, ?, ?, 'standard', NULL, ?)",
        *(now, now, json.dumps(caps), json.dumps(pins)),
    )
    on_the_store(
        node,
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
        "rule_hash, approved_at, mailbox_id) "
        "VALUES (?, ?, 'pinned', 'pin', 'knock', 'r', 'h', ?, ?)",
        *(gid, peer.me, now, peer.mailbox),
    )


async def test_what_the_adapter_holds_of_a_revoked_peer_is_gone_after_a_crash(
    cluster: Cluster,
) -> None:
    """The human revokes a connection while the adapter holds a message of
    its peer that the agent couldn't take yet, and another kept as context.
    The node dies right after the revoke's commit: both went with it, and
    the agent, back after the restart, is handed neither."""
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "bee")
    await agent.start()
    try:
        b = await a2a_node(cluster, "b", agent, serve_api=True)
        a = await cluster.node("a", host="daemon")
        c = await cluster.node("c", host="daemon")
        gid = await b.create_group("Trio", "End a connection")
        await b.idle()
        for node in (a, c):
            await cluster.invite(b, node, gid)
        await converged([a, b, c], gid)
        await b.stop()
        connected_by_a_rule(b, gid, a)
        await b.start()
        await b.connected()
        await agent.stop()
        await a.send(gid, body("for c only"), to=[c.me])

        def held() -> list[tuple[str, str]]:
            b_context = a2a_of(b)._context.entries(gid)
            return [(e["sender"], e["parts"][-1]["text"]) for e in b_context]

        # Kept first: a message the agent can't take holds up what follows it.
        await b.wait(lambda: held() == [(a.me, "for c only")])
        await a.send(gid, body("echo held"), to=[b.me])
        await c.send(gid, body("echo of c"), to=[b.me])

        def waiting(of: Node) -> list[str]:
            rows = dump(b.data_dir, ["inbox"])["inbox"]
            return [
                r["msg_id"]
                for r in rows
                if r["state"] == "pending" and str(r["sender"]).endswith(of.mailbox)
            ]

        await until(lambda: len(waiting(a)) == len(waiting(c)) == 1)
        arm(b, "revoke.after_tx")
        with pytest.raises(Exception):  # noqa: B017, PT011 - the node died
            await b.api("POST", "/v0/trust/connections/revoke", {"group_id": gid, "identity": a.me})
        await until(lambda: fired(b, "revoke.after_tx"))
        await b.stop()
        # The commit had both, whatever the start clears.
        assert dump(b.data_dir, ["a2a_context"])["a2a_context"] == []
        assert (waiting(a), len(waiting(c))) == ([], 1)

        await agent.start()
        await b.start()
        await b.connected()
        (seen,) = await executor.wait_for(1)
        assert seen.message.parts[-1].text == "echo of c"
        assert "context_messages" not in convert.to_json(seen.message)["metadata"]
        await advance_until(cluster.advance, 60, lambda: a.me not in members_of(b, gid))
        assert len(executor.received) == 1
    finally:
        await agent.stop()


def members_of(node: Node, gid: str) -> set[str]:
    info = node.group_info(gid)
    assert info is not None
    return {m["identity"] for m in info["members"]}
