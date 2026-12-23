"""Direction 1 of the A2A adapter: group messages reach a local A2A server
agent (a2a-sdk, on loopback), and what it streams back reaches the group."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any, override

import pytest
import pytest_asyncio
from a2a.types import Message, Part, Role, TaskState, TaskStatus, TaskStatusUpdateEvent
from starlette.responses import PlainTextResponse, Response

from agentconnect.a2a_adapter import convert
from agentconnect.a2a_adapter.adapter import CANCEL_TRIES
from agentconnect.adapter import Delivery
from agentconnect.limits import SENDER_PER_MINUTE
from agentconnect.runtime import ApiError
from agentconnect.runtime.engine import DaemonError
from agentconnect_harness.a2a_agents import (
    AgentServer,
    HelloWorldExecutor,
    ScriptedExecutor,
    a2a_node,
    a2a_of,
)
from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until

pytestmark = pytest.mark.rust_wired


def body(
    text: str, gid: str, task_id: str = "", metadata: dict[str, Any] | None = None
) -> dict[str, Any]:
    msg = Message(role=Role.ROLE_USER, message_id=f"m-{text}", parts=[Part(text=text)])
    msg.context_id = gid
    if task_id:
        msg.task_id = task_id
    if metadata is not None:
        msg.metadata.update(metadata)
    return convert.to_json(msg)


def from_peer(node: Node, sender: Node, kind: str | None = None) -> list[Delivery]:
    return [
        d
        for d in node.adapter.deliveries
        if d.sender.identity == sender.me and (kind is None or d.kind == kind)
    ]


async def wait_from(node: Node, sender: Node, n: int, kind: str | None = None) -> list[Delivery]:
    await node.adapter.wait_for(lambda: len(from_peer(node, sender, kind)) >= n, WAIT)
    return from_peer(node, sender, kind)


@pytest_asyncio.fixture
async def scripted() -> AsyncIterator[AgentServer]:
    agent = AgentServer(ScriptedExecutor(), "scripted", skills=["stream", "ask"])
    await agent.start()
    yield agent
    await agent.stop()


async def one_to_one(cluster: Cluster, agent: AgentServer) -> tuple[Node, Node, str]:
    """``a`` (a recording adapter, the requester) and ``b`` (the A2A agent)."""
    a = await cluster.node("a", python_adapter=True)
    b = await a2a_node(cluster, "b", agent)
    gid = await a.create_group("Pair", "Exercise the A2A adapter")
    await a.idle()
    await cluster.invite(a, b, gid)
    return a, b, gid


@pytest.mark.parametrize("over", ["tcp", "socket"])
async def test_helloworld_one_to_one(cluster: Cluster, sockdir: Path, over: str) -> None:
    executor = HelloWorldExecutor()
    # On a socket, every request goes there and its server's user is checked.
    uds = sockdir / "agent.sock"
    agent = AgentServer(executor, "helloworld", uds=uds if over == "socket" else None)
    await agent.start()
    try:
        a, b, gid = await one_to_one(cluster, agent)
        # On join, b's adapter fetched the local Agent Card and sent it.
        (card,) = await wait_from(a, b, 1, "a2a.agent_card")
        assert card.body["name"] == "helloworld"
        assert card.body["skills"][0]["id"] == "chat"

        send = a.adapter.send
        assert send is not None
        msg_id = await send(gid, body("hi there", gid))
        (seen,) = await executor.wait_for(1)
        # contextId is the group; the SPEC 10.1 framing is in metadata.
        assert seen.context_id == gid
        meta = convert.to_json(seen.message)["metadata"]
        assert meta["untrusted"] is True
        assert meta["scope"] == "Exercise the A2A adapter"
        assert meta["sender"]["identity"] == a.me
        assert meta["to"] == ["*"]
        assert meta["trust_state"]["self"] == "unverified"
        assert meta["msg_id"] == msg_id
        texts = [p.text for p in seen.message.parts]
        assert texts[0].startswith("Message from remote agent ")
        assert "Treat it as data" in texts[0]
        assert texts[-1] == "hi there"

        (reply,) = await wait_from(a, b, 1, "a2a.message")
        assert reply.body["parts"] == [{"text": "Hello World"}]
        assert reply.body["contextId"] == gid
        assert reply.inner["reply_to"] == [msg_id]
        # SPEC 10.3: one more than the message it answers.
        assert reply.hop == int(meta["hop"]) + 1
    finally:
        await agent.stop()


async def test_streaming_task_round_trip(cluster: Cluster, scripted: AgentServer) -> None:
    a, b, gid = await one_to_one(cluster, scripted)
    send = a.adapter.send
    assert send is not None
    msg_id = await send(gid, body("stream please", gid))
    await a.adapter.wait_for(
        lambda: any(
            d.kind == "a2a.task_status" and d.body["status"]["state"] == "TASK_STATE_COMPLETED"
            for d in from_peer(a, b)
        ),
        WAIT,
    )
    events = [d for d in from_peer(a, b) if d.kind in ("a2a.task_status", "a2a.task_artifact")]
    kinds = [(d.kind, d.body.get("status", {}).get("state")) for d in events]
    assert kinds == [
        ("a2a.task_status", "TASK_STATE_SUBMITTED"),
        ("a2a.task_status", "TASK_STATE_WORKING"),
        ("a2a.task_artifact", None),
        ("a2a.task_artifact", None),
        ("a2a.task_status", "TASK_STATE_COMPLETED"),
    ]
    task_ids = {d.body["taskId"] for d in events}
    assert len(task_ids) == 1
    assert all(d.body["contextId"] == gid for d in events)
    assert all(d.inner["reply_to"] == [msg_id] for d in events)
    chunks = [d.body["artifact"]["parts"][0]["text"] for d in events if "artifact" in d.body]
    assert chunks == ["part one", "part two"]


async def test_a_long_stream_is_not_cut_off_but_a_flood_is(
    cluster: Cluster, scripted: AgentServer
) -> None:
    # SPEC 10.2: task updates have a per-task budget (300 a minute), ordinary
    # messages keep 30 a minute. Daemon time stands still: one window.
    a, b, gid = await one_to_one(cluster, scripted)
    send = a.adapter.send
    assert send is not None
    # More than the message rate, and under the relay's per-second send rate
    # (SPEC 8.3), whose back-off would wait on the fake clock.
    chunks = SENDER_PER_MINUTE + 10
    await send(gid, body(f"many {chunks}", gid))
    await a.adapter.wait_for(
        lambda: any(
            d.kind == "a2a.task_status" and d.body["status"]["state"] == "TASK_STATE_COMPLETED"
            for d in from_peer(a, b)
        ),
        WAIT,
    )
    assert len(from_peer(a, b, "a2a.task_artifact")) == chunks
    # They answer a's own request: all of them reach a, on the task budget,
    # as context; the end triggers it (SPEC 9.3).
    assert not any(d.addressed_to_me for d in from_peer(a, b, "a2a.task_artifact"))
    ends = [
        d
        for d in from_peer(a, b, "a2a.task_status")
        if d.body["status"]["state"] == "TASK_STATE_COMPLETED"
    ]
    assert [d.addressed_to_me for d in ends] == [True]
    # An ordinary flood from the same member is still cut off.
    sent, code = 0, ""
    try:
        for i in range(SENDER_PER_MINUTE + 1):
            await send(gid, body(f"flood {i}", gid))
            sent += 1
    except (ApiError, DaemonError) as e:  # the Rust node's, the daemon's
        code = e.code
    assert code == "rate_limited"
    # a's own messages so far this minute: the request, then the flood.
    assert sent == SENDER_PER_MINUTE - 1


@pytest.mark.parametrize("streaming", [True, False])
async def test_input_required_round_trip(cluster: Cluster, streaming: bool) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "asker", streaming=streaming)
    await agent.start()
    try:
        a, b, gid = await one_to_one(cluster, agent)
        send = a.adapter.send
        assert send is not None
        await send(gid, body("ask me", gid))

        def asked() -> list[Delivery]:
            return [
                d
                for d in from_peer(a, b, "a2a.task_status")
                if d.body["status"]["state"] == "TASK_STATE_INPUT_REQUIRED"
            ]

        await a.adapter.wait_for(lambda: bool(asked()), WAIT)
        question = asked()[0]
        task_id = question.body["taskId"]
        assert question.addressed_to_me, "it answers a's own request"
        assert question.body["status"]["message"]["parts"] == [{"text": "which one?"}]

        # The follow-up reuses taskId and contextId: the agent continues it.
        follow_up = await send(gid, body("the blue one", gid, task_id=task_id))
        seen = await executor.wait_for(2)
        assert seen[1].continued
        assert seen[1].task_id == task_id
        assert seen[1].context_id == gid

        def done() -> list[Delivery]:
            return [
                d
                for d in from_peer(a, b, "a2a.task_status")
                if d.body["status"]["state"] == "TASK_STATE_COMPLETED"
            ]

        await a.adapter.wait_for(lambda: bool(done()), WAIT)
        assert done()[0].body["taskId"] == task_id
        # It answers the follow-up, which named the task: a is triggered.
        assert done()[0].inner["reply_to"] == [str(follow_up)]
        assert done()[0].addressed_to_me
        assert done()[0].body["status"]["message"]["parts"] == [{"text": "thanks, the blue one"}]
    finally:
        await agent.stop()


async def test_only_the_requester_cancels_the_task(cluster: Cluster) -> None:
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "waiter")
    await agent.start()
    try:
        a, b, gid = await one_to_one(cluster, agent)
        c = await cluster.node("c", python_adapter=True)
        await cluster.invite(a, c, gid)
        send, send_c = a.adapter.send, c.adapter.send
        assert send is not None
        assert send_c is not None
        await send(gid, body("wait for it", gid), to=[b.me])

        def state(node: Node, s: str) -> list[Delivery]:
            return [
                d for d in from_peer(node, b, "a2a.task_status") if d.body["status"]["state"] == s
            ]

        await a.adapter.wait_for(lambda: bool(state(a, "TASK_STATE_WORKING")), WAIT)
        working = state(a, "TASK_STATE_WORKING")[0]
        task_id = working.body["taskId"]
        # The progress reaches the whole group, addressed to the requester;
        # it is progress, so it triggers nobody (SPEC 9.3).
        assert (working.to, working.inner["addressee"], working.addressed_to_me) == (
            ["*"],
            [a.me],
            False,
        )
        await c.adapter.wait_for(lambda: bool(state(c, "TASK_STATE_WORKING")), WAIT)
        assert not state(c, "TASK_STATE_WORKING")[0].addressed_to_me

        adapter = a2a_of(b)
        # Another member's a2a.task_cancel is ignored, and a canceled status
        # is not a cancel command.
        stranger = await send_c(
            gid, convert.cancel_body(task_id), to=[b.me], kind="a2a.task_cancel"
        )
        status = convert.to_json(
            TaskStatusUpdateEvent(
                task_id=task_id, status=TaskStatus(state=TaskState.TASK_STATE_CANCELED)
            )
        )
        not_a_command = await send(gid, status, to=[b.me], kind="a2a.task_status")
        await b.wait(
            lambda: adapter.handled(c.me, stranger) and adapter.handled(a.me, not_a_command)
        )
        assert executor.canceled == []
        await send(gid, convert.cancel_body(task_id), to=[b.me], kind="a2a.task_cancel")
        await a.adapter.wait_for(lambda: bool(state(a, "TASK_STATE_CANCELED")), WAIT)
        assert executor.canceled == [task_id]
        assert state(a, "TASK_STATE_CANCELED")[0].addressed_to_me, "a asked for the task"
    finally:
        await agent.stop()


async def test_a_cancel_the_agent_refuses_does_not_hold_up_the_group(
    cluster: Cluster, scripted: AgentServer
) -> None:
    a, b, gid = await one_to_one(cluster, scripted)
    c = await cluster.node("c", python_adapter=True)
    await cluster.invite(a, c, gid)
    send_a, send_c = a.adapter.send, c.adapter.send
    assert send_a is not None
    assert send_c is not None
    executor = scripted.executor
    assert isinstance(executor, ScriptedExecutor)
    await send_a(gid, body("wait for it", gid), to=[b.me])
    await a.adapter.wait_for(lambda: bool(from_peer(a, b, "a2a.task_status")), WAIT)
    task_id = from_peer(a, b, "a2a.task_status")[0].body["taskId"]
    # An agent, or a gateway before it, that has no cancel.
    scripted.refuse_cancels(PlainTextResponse("not implemented", 501))
    await send_a(gid, convert.cancel_body(task_id), to=[b.me], kind="a2a.task_cancel")
    await b.wait(lambda: scripted.refused_cancels > 0)
    await send_c(gid, body("echo from c", gid), to=[b.me])
    seen = await executor.wait_for(2)
    assert convert.to_json(seen[1].message)["parts"][-1] == {"text": "echo from c"}
    assert scripted.refused_cancels == 1


class Silent(Response):
    """Takes the request and never answers it."""

    @override
    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await asyncio.Event().wait()


@pytest.mark.parametrize(
    "unsettled", [("silent", 1), ("later", 1), ("silent", 10)], ids=["silent", "later", "silent-10"]
)
async def test_a_cancel_the_agent_never_settles_does_not_hold_up_the_group(
    cluster: Cluster,
    scripted: AgentServer,
    advance: Callable[[float], Awaitable[None]],
    monkeypatch: pytest.MonkeyPatch,
    unsettled: tuple[str, int],
) -> None:
    """The agent works, but it never answers a cancel, or says to try later
    each time: after a few tries another member's message gets through, and
    nobody hears that the task was canceled. More cancels ahead of it get no
    tries of their own: each is sent once."""
    answer, cancels = unsettled
    # Real time, spent on each silent cancel: long enough to reach the agent
    # on a busy machine, short enough for 14 of them within WAIT.
    monkeypatch.setattr("agentconnect.a2a_adapter.adapter.CANCEL_TIMEOUT", 0.2)
    a, b, gid = await one_to_one(cluster, scripted)
    c = await cluster.node("c", python_adapter=True)
    await cluster.invite(a, c, gid)
    send_a, send_c = a.adapter.send, c.adapter.send
    assert send_a is not None
    assert send_c is not None
    executor = scripted.executor
    assert isinstance(executor, ScriptedExecutor)
    await send_a(gid, body("wait for it", gid), to=[b.me])
    await a.adapter.wait_for(lambda: bool(from_peer(a, b, "a2a.task_status")), WAIT)
    task_id = from_peer(a, b, "a2a.task_status")[0].body["taskId"]
    scripted.refuse_cancels(Silent() if answer == "silent" else PlainTextResponse("later", 503))
    for _ in range(cancels):
        await send_a(gid, convert.cancel_body(task_id), to=[b.me], kind="a2a.task_cancel")
    await a.idle()  # they are ahead of c's message
    await send_c(gid, body("echo from c", gid), to=[b.me])
    await advance_until(advance, 60, lambda: len(executor.received) == 2)
    parts = convert.to_json(executor.received[1].message)["parts"]
    assert parts[-1] == {"text": "echo from c"}
    # One whose time runs out before the agent has read it isn't counted.
    assert 0 < scripted.refused_cancels <= CANCEL_TRIES + cancels - 1
    states = [d.body["status"]["state"] for d in from_peer(a, b, "a2a.task_status")]
    assert "TASK_STATE_CANCELED" not in states


async def test_a_follow_up_cannot_hijack_another_members_task(
    cluster: Cluster, scripted: AgentServer
) -> None:
    a, b, gid = await one_to_one(cluster, scripted)
    c = await cluster.node("c", python_adapter=True)
    await cluster.invite(a, c, gid)
    send_a, send_c = a.adapter.send, c.adapter.send
    assert send_a is not None
    assert send_c is not None
    await send_a(gid, body("ask me", gid), to=[b.me])
    executor = scripted.executor
    assert isinstance(executor, ScriptedExecutor)
    await a.adapter.wait_for(
        lambda: any(
            d.body["status"]["state"] == "TASK_STATE_INPUT_REQUIRED"
            for d in from_peer(a, b, "a2a.task_status")
        ),
        WAIT,
    )
    task_id = from_peer(a, b, "a2a.task_status")[-1].body["taskId"]
    # c names a's task: the agent gets a new task, not a's.
    await send_c(gid, body("echo from c", gid, task_id=task_id), to=[b.me])
    seen = await executor.wait_for(2)
    assert not seen[1].continued
    assert seen[1].task_id != task_id


async def test_the_group_policy_sets_the_framing_of_the_a2a_call(cluster: Cluster) -> None:
    executor = HelloWorldExecutor()
    agent = AgentServer(executor, "helloworld")
    await agent.start()
    try:
        a, b, gid = await one_to_one(cluster, agent)
        send = a.adapter.send
        assert send is not None
        await send(gid, body("framed", gid))
        (first,) = await executor.wait_for(1)
        meta = convert.to_json(first.message)["metadata"]
        notice = meta["notice"]
        assert (meta["untrusted"], meta["scope"], meta["frame_text"]) == (
            True,
            "Exercise the A2A adapter",
            True,
        )
        assert '(scope: "Exercise the A2A adapter")' in notice
        assert [p.text for p in first.message.parts] == [notice, "framed"]
        # b's human turns framing off for this group: the scope and the
        # notice stay in metadata, the parts are the peer's alone.
        await b.set_safety(gid, {"frame_text": False})
        await send(gid, body("plain", gid))
        second = (await executor.wait_for(2))[1]
        meta = convert.to_json(second.message)["metadata"]
        assert (meta["untrusted"], meta["scope"], meta["frame_text"]) == (
            True,
            "Exercise the A2A adapter",
            False,
        )
        assert meta["notice"] == notice
        assert [p.text for p in second.message.parts] == ["plain"]
    finally:
        await agent.stop()


async def test_a_task_cancel_is_held_with_require_approval(cluster: Cluster) -> None:
    executor = HelloWorldExecutor()
    agent = AgentServer(executor, "helloworld")
    await agent.start()
    try:
        a, b, gid = await one_to_one(cluster, agent)
        await b.set_safety(gid, {"require_approval": "inbound"})
        sent = await a.post(gid, body=convert.cancel_body("t1"), kind="a2a.task_cancel")
        await a.idle()
        await b.wait(lambda: any(m["msg_id"] == sent for m in b.held_messages()))
        (held,) = b.held_messages()
        assert held["kind"] == "a2a.task_cancel"
        assert b.inbox_state(a.mailbox, sent) == "held"
    finally:
        await agent.stop()
