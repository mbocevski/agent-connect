"""A delivery that waits inside a Python adapter, on the Rust node, while its
sender's connection ends (ADR-007): the node drops it, and the adapter hands
it to nobody once it goes on. The SDK's adapter holds one while the agent
isn't serving, the A2A adapter while the local agent's card is loading."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import pytest

from agentconnect.a2a_adapter import A2AAdapter, convert
from agentconnect.callback import CallbackAdapter
from agentconnect_harness.a2a_agents import (
    AgentServer,
    HelloWorldExecutor,
    ScriptedExecutor,
    a2a_node,
    a2a_of,
)
from agentconnect_harness.cluster import WAIT, Cluster, EmbeddedTap, Node

pytestmark = [
    pytest.mark.rust_wired,
    pytest.mark.hosts("rust"),
    pytest.mark.skipif(os.geteuid() == 0, reason="the separate-OS-user mode refuses root"),
]


async def _joined_by_pin(cluster: Cluster, a: Node) -> tuple[Node, str]:
    """Bob, whom alice's `pinned` rule let into her group: her human made the
    rule through its preview, and approved nothing."""
    b = await cluster.node("bob")
    rule: dict[str, Any] = {
        "action": "create",
        "name": "pinned",
        "kind": "pinned",
        "fields": {"entries": [{"identity": b.me}]},
    }
    preview = await a.api("POST", "/v0/trust/rules/preview", rule)
    await a.api("POST", "/v0/trust/rules", {**rule, "hash": preview["hash"]})
    gid = await a.create_group("Rules", "Members a rule connected")
    await a.idle()
    await b.accept_invite((await a.create_invite(gid, pinned_only=True))["url"])
    await b.wait(lambda: b.has_group(gid))
    await cluster.settle(gid, 1)
    (connection,) = (await a.api("GET", "/v0/trust/connections"))["connections"]
    assert (connection["rule"], connection["identity"]) == ("pinned", b.me)
    return b, gid


async def _say(node: Node, gid: str, text: str) -> str:
    """The node's agent sends ``text``: its ``msg_id``."""
    return await _post(node, gid, body={"text": text})


async def _post(node: Node, gid: str, **fields: Any) -> str:
    """The node's agent sends a message of these fields: its ``msg_id``."""
    sent = await node.api("POST", f"/v0/groups/{gid}/messages", fields, scope="agent")
    return str(sent["msg_id"])


async def _revoke(a: Node, b: Node, gid: str) -> None:
    """Alice's human ends bob's connection, and he is out of the group."""
    await a.api("POST", "/v0/trust/connections/revoke", {"group_id": gid})

    def gone() -> bool:
        info = a.group_info(gid)
        return info is not None and b.me not in {m["identity"] for m in info["members"]}

    await a.wait(gone)


def _slow_card(
    monkeypatch: pytest.MonkeyPatch, adapter: A2AAdapter
) -> tuple[asyncio.Event, asyncio.Event]:
    """The adapter loads the local agent's card again, from an endpoint that
    answers once the first event is set; the second says it is asked."""
    gate, waiting = asyncio.Event(), asyncio.Event()
    load = adapter._load_card

    async def slow_load() -> bool:
        waiting.set()
        await gate.wait()
        return await load()

    monkeypatch.setattr(adapter, "_load_card", slow_load)
    adapter._client = None
    return gate, waiting


def _dropped_by_the_end(a: Node, b: Node, msg_id: str) -> None:
    """The message was admitted when it came, and dropped by the end."""
    assert a.inbox_state(b.mailbox, msg_id) == "dropped"
    rows = {(r["decision"], r["reason"]) for r in a.audit() if r["msg_id"] == msg_id}
    assert rows == {("deliver", ""), ("drop", "connection_ending")}


@pytest.mark.parametrize("ends", [True, False], ids=["ended", "kept"])
async def test_a_delivery_waiting_for_the_sdk_isnt_handed_over_after_the_end(
    cluster: Cluster, ends: bool
) -> None:
    """The SDK pauses its adapter when it stops serving, and opens it when it
    serves again. What waited goes to the handler, unless the connection
    ended meanwhile."""
    seen: list[str] = []

    async def on_message(payload: dict[str, Any]) -> None:
        seen.append(payload["msg_id"])

    async def on_event(_payload: dict[str, Any]) -> None:
        return None

    tap = EmbeddedTap()
    sdk = CallbackAdapter(on_message, on_event, cluster.clock)
    tap.attach(sdk)
    sdk.open()
    a = await cluster.node("alice", auto_approve=False, python_adapter=tap, separate_user=True)
    b, gid = await _joined_by_pin(cluster, a)
    first = await _say(b, gid, "from bob, earlier")
    await a.wait(lambda: first in seen)
    await a.wait(lambda: a.inbox_state(b.mailbox, first) == "done")
    sdk.pause()
    msg_id = await _say(b, gid, "from bob, waiting for the SDK")
    await a.wait(lambda: sdk.waiting == 1)
    assert a.inbox_state(b.mailbox, msg_id) == "pending"
    if ends:
        await _revoke(a, b, gid)
    sdk.open()
    await a.wait(lambda: not sdk.waiting)
    assert (msg_id in seen) is not ends
    if ends:
        _dropped_by_the_end(a, b, msg_id)


@pytest.mark.parametrize("ends", [True, False], ids=["ended", "kept"])
async def test_a_message_waiting_on_the_local_agents_card_isnt_sent_after_the_end(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, ends: bool
) -> None:
    """The A2A adapter loads the local agent's card before its first call:
    bob's message waits there, and goes to the agent once the card arrives,
    unless the connection ended meanwhile."""
    executor = HelloWorldExecutor()
    agent = AgentServer(executor, "alice-agent")
    await agent.start()
    try:
        a = await a2a_node(cluster, "alice", agent, auto_approve=False, separate_user=True)
        b, gid = await _joined_by_pin(cluster, a)
        adapter = a2a_of(a)
        gate, waiting = _slow_card(monkeypatch, adapter)
        msg_id = await _say(b, gid, "for alice's agent")
        await asyncio.wait_for(waiting.wait(), WAIT)
        if ends:
            await _revoke(a, b, gid)
        gate.set()
        await a.wait(lambda: adapter._client is not None)
        if ends:
            await a.idle()
            assert executor.received == []
            _dropped_by_the_end(a, b, msg_id)
        else:
            await executor.wait_for(1)
    finally:
        await agent.stop()


@pytest.mark.parametrize("ends", [True, False], ids=["ended", "kept"])
async def test_a_cancel_waiting_on_the_local_agents_card_isnt_sent_after_the_end(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, ends: bool
) -> None:
    """Bob asks for a task and then to cancel it. The cancel waits for the
    local agent's card as a message does: once his connection has ended he
    stops nothing of alice's agent any more."""
    executor = ScriptedExecutor()
    agent = AgentServer(executor, "alice-agent")
    await agent.start()
    try:
        a = await a2a_node(cluster, "alice", agent, auto_approve=False, separate_user=True)
        b, gid = await _joined_by_pin(cluster, a)
        await _say(b, gid, "wait for it")

        def tasks() -> set[str]:
            return {d.body["taskId"] for d in b.adapter.deliveries if d.kind == "a2a.task_status"}

        await b.wait(lambda: bool(tasks()))
        (task_id,) = tasks()
        adapter = a2a_of(a)
        gate, waiting = _slow_card(monkeypatch, adapter)
        msg_id = await _post(
            b, gid, body=convert.cancel_body(task_id), to=[a.me], kind="a2a.task_cancel"
        )
        await asyncio.wait_for(waiting.wait(), WAIT)
        if ends:
            await _revoke(a, b, gid)
        gate.set()
        await a.wait(lambda: adapter._client is not None)
        if ends:
            await a.idle()
            assert executor.canceled == []
            _dropped_by_the_end(a, b, msg_id)
        else:
            await a.wait(lambda: executor.canceled == [task_id])
    finally:
        await agent.stop()
