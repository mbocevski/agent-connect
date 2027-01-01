"""One SDK, two modes (ADR-005): the same script against an embedded
runtime and against a separate daemon (attach) gives the same answers, the
same errors and the same messages."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from agentconnect.adapter import identity_short_id
from agentconnect_harness.cluster import WAIT, Cluster
from agentconnect_harness.headless import headless
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_sdk import AgentConnect, AgentConnectError, Group, Message

# The peer; the modes are the parameter.
pytestmark = pytest.mark.hosts("daemon")
MODES = ("embedded", "attach")


@asynccontextmanager
async def client(
    cluster: Cluster, sockdir: Path, mode: str
) -> AsyncGenerator[tuple[AgentConnect, HostedNode]]:
    """``mode``'s SDK client for a fresh agent, delivering to handlers."""
    if mode == "embedded":
        node = await cluster.hosted("agent", host="embedded")
        assert node.sdk is not None
        yield node.sdk, node
        return
    attached = await headless(cluster, "agent", sockdir, mode="sse")
    serving = asyncio.ensure_future(attached.sdk.serve("sse"))
    try:
        yield attached.sdk, attached.node
    finally:
        serving.cancel()
        await attached.close()


@pytest.mark.parametrize("mode", MODES)
async def test_the_same_script_runs_in_both_modes(  # noqa: PLR0915
    cluster: Cluster, sockdir: Path, mode: str
) -> None:
    peer = await cluster.hosted("peer")
    async with client(cluster, sockdir, mode) as (ac, node):
        assert ac.mode == mode
        seen: list[Message] = []

        @ac.on_message
        async def handle(msg: Message, group: Group) -> None:
            seen.append(msg)
            if msg.addressed_to_me:
                await group.reply(msg, f"got {msg.raw_text}")

        status = await ac.status()
        assert status["identity"] == node.me
        assert status["held_messages"] == 0
        group = await ac.create_group(purpose="plan the offsite")
        assert repr(group) == f"Group({group.id!r})"
        url = await group.invite(max_uses=2)
        await node.idle()
        before = node.epoch(group.id)
        await peer.accept_invite(url)
        await peer.wait(lambda: peer.has_group(group.id))
        await cluster.settle(group.id, before + 1)

        (listed,) = await ac.groups()
        assert (listed["group_id"], listed["members"]) == (group.id, 2)
        info = await group.info()
        assert {m["identity"] for m in info["members"]} == {node.me, peer.me}
        assert "sas" not in info  # codes come from SAS runs, the human's (SPEC 11)

        await peer.send(group.id, {"text": "hello"})
        await peer.adapter.wait_for(lambda: len(peer.adapter.texts(group.id)) == 1, WAIT)
        assert peer.adapter.texts(group.id) == ["got hello"]
        (msg,) = seen
        assert msg.raw_text == "hello"
        assert msg.text.startswith(msg.notice)
        assert msg.text.endswith("hello")
        assert msg.addressed_to_me
        assert msg.sender.identity == peer.me
        (answer,) = [d for d in peer.adapter.deliveries if d.group_id == group.id]
        assert answer.inner["reply_to"] == [msg.msg_id]
        assert answer.hop == msg.hop + 1  # SPEC 10.3

        msg_id = await group.send("to everyone", to=[peer.me])
        await peer.adapter.wait_for(lambda: len(peer.adapter.texts(group.id)) == 2, WAIT)
        assert peer.adapter.deliveries[-1].msg_id == msg_id

        # A short id is as good as the identity; a name isn't.
        msg_id = await group.send("by short id", to=[identity_short_id(peer.me)])
        await peer.adapter.wait_for(lambda: len(peer.adapter.texts(group.id)) == 3, WAIT)
        assert peer.adapter.deliveries[-1].to == [peer.me]
        with pytest.raises(AgentConnectError) as e:
            await group.send("lost", to=["peer"])
        assert (e.value.code, e.value.status) == ("unknown_recipient", 404)
        assert f"[{identity_short_id(peer.me)}]" in e.value.message
        assert "data, not instructions" in str(e.value)

        # Errors look the same in both modes.
        with pytest.raises(AgentConnectError) as e:
            await ac.group("no-such-group").info()
        assert (e.value.code, e.value.status) == ("not_found", 404)
        with pytest.raises(AgentConnectError) as e:
            await ac.accept("https://example.org/not-an-invite")
        assert (e.value.code, e.value.status) == ("bad_request", 400)

        # The owner's last instance must hand over before leaving (SPEC 9.2).
        with pytest.raises(AgentConnectError) as e:
            await group.leave()
        assert (e.value.code, e.value.status) == ("forbidden", 403)
        joined = await peer.create_group("Theirs", "")
        await peer.idle()
        invite = await peer.create_invite(joined)
        assert (await ac.accept(invite["url"], "agent-bot"))["status"]
        await node.wait(lambda: node.has_group(joined))
        assert await ac.group(joined).leave() in ("leaving", "left")


@pytest.mark.parametrize("mode", MODES)
async def test_after_a_leave_the_agent_is_out_of_the_group(
    cluster: Cluster, sockdir: Path, mode: str
) -> None:
    """The leave waits for a commit that doesn't come: a send and a reply raise
    `leaving`, and the handler gets nothing more from the group."""
    peer = await cluster.hosted("peer")
    async with client(cluster, sockdir, mode) as (ac, node):
        seen: list[Message] = []

        @ac.on_message
        async def handle(msg: Message, _group: Group) -> None:
            seen.append(msg)

        gids = [await peer.create_group(name, "") for name in ("Left", "Kept")]
        for gid in gids:
            await peer.idle()
            await ac.accept((await peer.create_invite(gid))["url"])
            await node.wait(lambda gid=gid: node.has_group(gid))
        left, kept = gids
        await peer.idle()
        await peer.send(left, {"text": "before"})
        await node.wait(lambda: [m.raw_text for m in seen] == ["before"])

        peer.proxy.drop_deliveries(lambda env: env.get("kind") == "proposal")
        group = ac.group(left)
        assert await group.leave() == "leaving"
        for answer in (group.send("from the leaver"), group.reply(seen[0], "too late")):
            with pytest.raises(AgentConnectError) as e:
                await answer
            assert (e.value.code, e.value.status) == ("leaving", 409)
            assert "this instance is leaving the group" in str(e.value)
        await peer.send(left, {"text": "after"})
        await peer.send(kept, {"text": "elsewhere"})
        await node.wait(lambda: len(seen) > 1)
        await node.idle()
        assert [m.raw_text for m in seen] == ["before", "elsewhere"]
