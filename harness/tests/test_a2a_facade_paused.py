"""End-to-end paused group behaviour: facade refusal before send, waiting-call
termination on responder pause, bystander pause ignored, human message + agent
answer while guard is tripped, ``groups show`` and ``group resume``."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx
import pytest_asyncio
from a2a.client import A2ACardResolver, Client, ClientConfig, ClientFactory
from a2a.types import (
    AgentCard,
    Message,
    Part,
    Role,
    SendMessageRequest,
    StreamResponse,
    TaskState,
)

from agentconnect.a2a_adapter import A2AAdapter
from agentconnect_harness.a2a_agents import (
    AgentServer,
    ScriptedExecutor,
    a2a_node,
    a2a_of,
)
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged


@dataclass
class FacadeHandle:
    http: httpx.AsyncClient
    stream: Client
    plain: Client


async def open_facade(node: Node, group_id: str, member: str | None = None) -> FacadeHandle:
    adapter: A2AAdapter = a2a_of(node)
    assert adapter.facade is not None
    url = adapter.facade.url(group_id, member)
    http = httpx.AsyncClient(
        headers={"Authorization": f"Bearer {adapter.facade_token}"},
        timeout=WAIT,
    )
    card: AgentCard = await A2ACardResolver(http, url).get_agent_card()
    return FacadeHandle(
        http=http,
        stream=ClientFactory(ClientConfig(httpx_client=http, streaming=True)).create(card),
        plain=ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card),
    )


def req(text: str) -> SendMessageRequest:
    return SendMessageRequest(
        message=Message(role=Role.ROLE_USER, message_id=f"u-{text}", parts=[Part(text=text)])
    )


async def collect(stream: AsyncIterator[StreamResponse]) -> list[StreamResponse]:
    return [r async for r in stream]


async def cli_for(cfg_path: Any, *args: str) -> tuple[int, str]:
    res = await asyncio.to_thread(run_cli, [*args, "--config", str(cfg_path)])
    return res.exit_code, res.stdout


@pytest_asyncio.fixture
async def scripted() -> AsyncIterator[AgentServer]:
    agent = AgentServer(ScriptedExecutor(), "scripted", skills=["stream"])
    await agent.start()
    try:
        yield agent
    finally:
        await agent.stop()


async def test_facade_paused_group_and_group_resume(
    cluster: Cluster, scripted: AgentServer, advance: Any
) -> None:
    a = await a2a_node(cluster, "a", facade=True, serve_api=True)
    b = await a2a_node(cluster, "b", scripted)
    c = await cluster.node("c", python_adapter=True)
    cfg_path = cluster.tmp / "a.toml"
    cfg_path.write_text(
        f'[relay]\nurl = "{a.proxy.url}"\n'
        f'[daemon]\ndata_dir = "{a.data_dir}"\nkeystore = "file"\n'
        f'[api]\nsocket = "{a.socket}"\n',
        encoding="utf-8",
    )
    gid = await a.create_group("Ops", "Trip planning")
    await a.change_policy(gid, {"max_agent_turns": 2})
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    await converged([a, b, c], gid)
    await a.wait(lambda: b.me in a2a_of(a).peer_cards(gid))

    f = await open_facade(a, gid, member=b.me)
    executor = scripted.executor
    assert isinstance(executor, ScriptedExecutor)
    expected_msg = (
        f"the group is paused after 2 agent turns; a person lifts it with "
        f"`agentconnect group resume {gid}`"
    )
    try:
        (r1,) = await collect(f.plain.send_message(req("echo one")))
        assert r1.message.parts[0].text.endswith("echo one")

        seen_before = len(executor.received)
        (refused,) = await asyncio.wait_for(collect(f.plain.send_message(req("echo two"))), WAIT)
        assert refused.task.status.state == TaskState.TASK_STATE_REJECTED
        assert refused.task.status.message.parts[0].text == expected_msg
        assert len(executor.received) == seen_before

        await advance(30.0)
        expected_since = int(cluster.clock.now().timestamp())
        await a.post(gid, text="raw hop 3", to=[b.me])
        await a.wait(lambda: (a.group_info(gid) or {}).get("paused") is not None)

        code_txt, out_txt = await cli_for(cfg_path, "groups", "show", gid)
        assert code_txt == 0
        assert "Paused    loop guard (2 agent turns) since " in out_txt
        assert f"Lift with `agentconnect group resume {gid}`." in out_txt
        code_j, out_j = await cli_for(cfg_path, "groups", "show", gid, "--json")
        assert code_j == 0
        assert json.loads(out_j)["paused"] == {
            "by": "self",
            "reason": "loop_guard",
            "since": expected_since,
        }

        before_c = len(c.adapter.texts(gid))
        await a.post(gid, scope="human", text="echo from person", to=[b.me])
        await c.adapter.wait_for(
            lambda: any("echo from person" in t for t in c.adapter.texts(gid)[before_c:]), WAIT
        )

        code_r, out_r = await cli_for(cfg_path, "group", "resume", gid)
        assert code_r == 0
        assert f"Resumed {gid}" in out_r
        await b.wait(lambda: (b.group_info(gid) or {}).get("paused") is None)
        code_r2, out_r2 = await cli_for(cfg_path, "group", "resume", gid)
        assert code_r2 == 0
        assert "was not paused here" in out_r2
        await _check_waiting_call_pause(cluster, a, b, c, gid, f, executor, advance)
    finally:
        await f.http.aclose()


async def _check_waiting_call_pause(  # noqa: PLR0913, PLR0917
    cluster: Cluster,
    a: Node,
    b: Node,
    c: Node,
    gid: str,
    f: FacadeHandle,
    executor: ScriptedExecutor,
    advance: Any,
) -> None:
    waiting = asyncio.ensure_future(collect(f.stream.send_message(req("wait here"))))
    seen = await executor.wait_for(len(executor.received) + 1)
    sent_msg_id = str(seen[-1].message.metadata["msg_id"])
    await advance(15.0)
    c_since = int(cluster.clock.now().timestamp())
    await c.post(gid, scope="human", kind="control.pause", body={"reason": "human"})
    await a.wait(lambda: (a.group_info(gid) or {}).get("paused") is not None)
    info = a.group_info(gid)
    assert info is not None
    assert info["paused"] == {"by": c.me, "reason": "human", "since": c_since}
    assert not waiting.done()

    await b.post(
        gid,
        scope="human",
        kind="control.pause",
        body={"reason": "human"},
        reply_to=[sent_msg_id],
    )
    stream_out = await asyncio.wait_for(waiting, WAIT)
    assert stream_out[-1].status_update.status.state == TaskState.TASK_STATE_REJECTED
    want = (
        f"the group was paused by a person; a person lifts it with "
        f"`agentconnect group resume {gid}`"
    )
    assert stream_out[-1].status_update.status.message.parts[0].text == want
    info_after = a.group_info(gid)
    assert info_after is not None
    assert info_after["paused"] == {"by": c.me, "reason": "human", "since": c_since}
