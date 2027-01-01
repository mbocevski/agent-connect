"""End-to-end own Agent Card limit reporting on a real node and CLI."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import pytest_asyncio

from agentconnect_harness.a2a_agents import (
    AgentServer,
    HelloWorldExecutor,
    a2a_node,
    a2a_of,
)
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, converged

TOO_LARGE = (
    "own Agent Card won't be sent (skills: 30, at most 16); "
    "shorten it in your agent, then restart AgentConnect"
)


@pytest_asyncio.fixture
async def oversized_agent() -> AsyncIterator[AgentServer]:
    skills = [f"skill-{i}" for i in range(30)]
    agent = AgentServer(HelloWorldExecutor(), "oversized", skills=skills)
    await agent.start()
    try:
        yield agent
    finally:
        await agent.stop()


async def cli_for(cfg_path: Any, *args: str) -> tuple[int, str]:
    res = await asyncio.to_thread(run_cli, [*args, "--config", str(cfg_path)])
    return res.exit_code, res.stdout


async def test_oversized_own_card_warns_in_status_is_not_sent_and_inbound_still_works(
    cluster: Cluster, oversized_agent: AgentServer
) -> None:
    a = await a2a_node(cluster, "a", oversized_agent, serve_api=True)
    b = await a2a_node(cluster, "b", facade=True)
    cfg_path = cluster.tmp / "a.toml"
    cfg_path.write_text(
        f'[relay]\nurl = "{a.proxy.url}"\n'
        f'[daemon]\ndata_dir = "{a.data_dir}"\nkeystore = "file"\n'
        f'[api]\nsocket = "{a.socket}"\n',
        encoding="utf-8",
    )

    code_txt, out_txt = await cli_for(cfg_path, "status")
    assert code_txt == 0
    assert f"warning      {TOO_LARGE}" in out_txt

    code_j, out_j = await cli_for(cfg_path, "status", "--json")
    assert code_j == 0
    status_data = json.loads(out_j)
    assert status_data["own_card_refused"] == {
        "limit": "skills",
        "value": 30,
        "max": 16,
        "warning": TOO_LARGE,
    }

    # Join a group: the 30-skill card is NOT sent, while inbound messages still trigger `a`.
    gid = await a.create_group("Ops", "Testing")
    await a.idle()
    await cluster.invite(a, b, gid)
    await converged([a, b], gid)
    await b.post(gid, scope="human", text="ping oversized")
    executor = oversized_agent.executor
    assert isinstance(executor, HelloWorldExecutor)
    await executor.wait_for(1, WAIT)
    await b.idle()
    assert a.me not in a2a_of(b).peer_cards(gid)
