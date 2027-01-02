"""End-to-end unreachable/wrong local A2A agent warning and late card loading."""

from __future__ import annotations

import asyncio
import json
import os
import random
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.types import Message, Part, Role, SendMessageRequest
from starlette.applications import Starlette
from starlette.responses import HTMLResponse
from starlette.routing import Route

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions
from agentconnect.a2a_adapter import adapter as adapter_module
from agentconnect.a2a_adapter.serve import LoopbackServer
from agentconnect_harness.a2a_agents import AgentServer, HelloWorldExecutor, a2a_node, a2a_of
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import Cluster, Node, converged
from agentconnect_sdk import AgentConnect


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _cfg_file(cluster: Cluster, node: Node, name: str) -> Path:
    path = cluster.tmp / f"{name}.toml"
    path.write_text(
        f'[relay]\nurl = "{node.proxy.url}"\n'
        f'[daemon]\ndata_dir = "{node.data_dir}"\nkeystore = "file"\n'
        f'[api]\nsocket = "{node.socket}"\n',
        encoding="utf-8",
    )
    return path


async def _cli(cfg_path: Path, *args: str) -> tuple[int, str]:
    res = await asyncio.to_thread(run_cli, [*args, "--config", str(cfg_path)])
    return res.exit_code, res.stdout


async def _node_with_url(
    cluster: Cluster,
    name: str,
    url: str,
    *,
    uds: Path | None = None,
    facade: bool = False,
) -> Node:
    def make(config: Any, _clock: Any) -> list[Any]:
        options = A2AOptions(
            local_agent_url=url,
            local_agent_socket=uds,
            receiver_uids=frozenset({os.geteuid()}),
            facade_port=0 if facade else None,
            data_dir=config.data_dir,
        )
        return [A2AAdapter(options)]

    return await cluster.node(name, default_adapter="a2a", make_adapters=make, serve_api=True)


async def test_dead_address_and_address_with_password_warn_plain_and_human(
    cluster: Cluster, rng: random.Random
) -> None:
    port = _unused_port()
    pw = f"secret-{rng.randrange(10**9)}"
    url = f"http://opuser:{pw}@127.0.0.1:{port}/private-path?k={pw}#frag"
    a = await _node_with_url(cluster, "a", url)
    cfg = _cfg_file(cluster, a, "a")
    want_msg = (
        f"your agent's card at http://127.0.0.1:{port} hasn't loaded (nothing usable answers); "
        "start the agent or check a2a.local_agent_url"
    )
    plain_msg = (
        "your agent's card hasn't loaded, so others can't see it; "
        "for the reason: agentconnect status --human"
    )
    want_obj = {
        "endpoint": f"http://127.0.0.1:{port}",
        "reason": "refused",
        "warning": want_msg,
    }

    # Human token gets endpoint + reason; agent token (API, SDK) gets only own_card_unloaded: True.
    st_human, human_data = await a.request("GET", "/v0/status", token=a.token("human"))
    assert st_human == 200
    assert human_data.get("own_card_unavailable") == want_obj
    assert "own_card_unloaded" not in human_data

    st_agent, agent_data = await a.request("GET", "/v0/status", token=a.token("agent"))
    assert st_agent == 200
    assert agent_data.get("own_card_unloaded") is True
    assert "own_card_unavailable" not in agent_data
    async with AgentConnect(data_dir=a.data_dir, socket=a.socket) as sdk:
        sdk_status = await sdk.status()
        assert sdk_status.get("own_card_unloaded") is True
        assert "own_card_unavailable" not in sdk_status

    code_h, out_h = await _cli(cfg, "status", "--human")
    assert code_h == 0
    assert f"warning      {want_msg}" in out_h
    assert plain_msg not in out_h
    assert out_h.count("warning") == 1

    code_a, out_a = await _cli(cfg, "status")
    assert code_a == 0
    assert f"warning      {plain_msg}" in out_a
    assert want_msg not in out_a
    assert out_a.count("warning") == 1

    agent_serialized = json.dumps(agent_data) + out_a
    for leaked in (f"127.0.0.1:{port}", str(port), "refused"):
        assert leaked not in agent_serialized
    serialized = json.dumps(human_data) + out_h + agent_serialized
    for secret in ("opuser", pw, "private-path", "frag"):
        assert secret not in serialized


async def test_wrong_thing_and_other_agent_answering_at_address(cluster: Cluster) -> None:
    wrong_srv = LoopbackServer(
        Starlette(routes=[Route("/{path:path}", lambda _r: HTMLResponse("<b>wrong-server</b>"))]),
        0,
    )
    other_agent = AgentServer(
        HelloWorldExecutor(), "other-secret-name", card_url="http://127.0.0.1:1/"
    )
    await wrong_srv.start()
    await other_agent.start()
    try:
        w = await _node_with_url(cluster, "w", f"http://127.0.0.1:{wrong_srv.port}/")
        o = await _node_with_url(cluster, "o", other_agent.url)

        _, w_status = await w.request("GET", "/v0/status", token=w.token("human"))
        assert w_status.get("own_card_unavailable") == {
            "endpoint": f"http://127.0.0.1:{wrong_srv.port}",
            "reason": "not_agent_card",
            "warning": (
                f"your agent's card at http://127.0.0.1:{wrong_srv.port} hasn't loaded "
                "(not an Agent Card); check what listens at a2a.local_agent_url "
                "and the path in it"
            ),
        }
        assert "wrong-server" not in json.dumps(w_status)

        origin = other_agent.url.rstrip("/")
        _, o_status = await o.request("GET", "/v0/status", token=o.token("human"))
        assert o_status.get("own_card_unavailable") == {
            "endpoint": origin,
            "reason": "other_agent",
            "warning": (
                f"your agent's card at {origin} hasn't loaded "
                "(its card names another address; localhost and 127.0.0.1 count as different); "
                "match the URL in its card with a2a.local_agent_url"
            ),
        }
        assert "other-secret-name" not in json.dumps(o_status)
        assert "127.0.0.1:1" not in json.dumps(o_status)
    finally:
        await wrong_srv.stop()
        await other_agent.stop()


async def test_agent_started_later_loads_on_newcomer_join_and_clears_warning(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "CARD_PAUSE", 0.0)
    uds = sockdir / "late-join.sock"
    agent = AgentServer(HelloWorldExecutor(), "late-joiner", uds=uds)
    try:
        a = await cluster.node("a")
        b = await _node_with_url(cluster, "b", "http://localhost/", uds=uds)
        _, before = await b.request("GET", "/v0/status", token=b.token("human"))
        assert before.get("own_card_unavailable", {}).get("reason") == "refused"

        gid = await a.create_group("Ops", "Late agent")
        await cluster.invite(a, b, gid)
        await converged([a, b], gid)
        await cluster.advance(5)

        # Now the local agent comes up, and newcomer `c` joins (no message sent to `b`).
        await agent.start()
        c = await cluster.node("c")
        await cluster.invite(a, c, gid)
        await converged([a, b, c], gid)

        await b.wait(lambda: a2a_of(b).capabilities().agent_card is not None)
        _, after = await b.request("GET", "/v0/status", token=b.token("human"))
        assert "own_card_unavailable" not in after
        _, after_agent = await b.request("GET", "/v0/status", token=b.token("agent"))
        assert "own_card_unloaded" not in after_agent

        await cluster.advance(5)
        for viewer in (a, c):
            await viewer.wait(
                lambda v=viewer: (
                    next(
                        (
                            m["display_name"]
                            for m in (v.group_info(gid) or {}).get("members", [])
                            if m["identity"] == b.me
                        ),
                        None,
                    )
                    == "late-joiner"
                )
            )
    finally:
        await agent.stop()


async def test_agent_started_later_loads_on_facade_send_and_clears_warning(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "CARD_PAUSE", 0.0)
    uds = sockdir / "late-facade.sock"
    peer_agent = AgentServer(HelloWorldExecutor(), "peer-a")
    agent = AgentServer(HelloWorldExecutor(), "late-facade", uds=uds)
    await peer_agent.start()
    try:
        a = await a2a_node(cluster, "a", peer_agent)
        b = await _node_with_url(cluster, "b", "http://localhost/", uds=uds, facade=True)
        gid = await a.create_group("Ops", "Late facade")
        await cluster.invite(a, b, gid)
        await converged([a, b], gid)
        await cluster.advance(5)
        assert a2a_of(b).capabilities().agent_card is None

        # Start `b`'s local agent, then send from `b`'s facade client.
        await agent.start()
        facade = a2a_of(b).facade
        assert facade is not None
        headers = {"Authorization": f"Bearer {a2a_of(b).facade_token}"}
        base = f"http://127.0.0.1:{facade.port}/g/{gid}/"
        async with httpx.AsyncClient(headers=headers, trust_env=False) as http:
            card = await A2ACardResolver(http, base).get_agent_card()
            client = ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card)
            msg = Message(
                role=Role.ROLE_USER,
                message_id="m-facade-1",
                parts=[Part(text="hello from facade")],
            )
            async for _ in client.send_message(SendMessageRequest(message=msg)):
                break

        await b.wait(lambda: a2a_of(b).capabilities().agent_card is not None)
        _, after = await b.request("GET", "/v0/status", token=b.token("human"))
        assert "own_card_unavailable" not in after
        _, after_agent = await b.request("GET", "/v0/status", token=b.token("agent"))
        assert "own_card_unloaded" not in after_agent
        await cluster.advance(5)
        await a.wait(
            lambda: (
                next(
                    (
                        m["display_name"]
                        for m in (a.group_info(gid) or {}).get("members", [])
                        if m["identity"] == b.me
                    ),
                    None,
                )
                == "late-facade"
            )
        )
    finally:
        await agent.stop()
        await peer_agent.stop()


async def test_asking_for_the_status_clears_the_warning_of_an_agent_started_later(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    uds = sockdir / "late.sock"
    agent = AgentServer(HelloWorldExecutor(), "late", uds=uds)
    a = await _node_with_url(cluster, "a", "http://localhost/", uds=uds)
    cfg = _cfg_file(cluster, a, "a")
    _, out = await _cli(cfg, "status", "--human")
    assert (
        f"warning      your agent's card at {uds} hasn't loaded (nothing usable answers); "
        "start the agent or check a2a.local_agent_socket"
    ) in out
    await agent.start()
    try:
        # A person's own status tries at once, in the pause too, and waits.
        _, out = await _cli(cfg, "status", "--human")
        assert "warning" not in out
        _, out = await _cli(cfg, "status")
        assert "warning" not in out

        # The plain one has it tried in the background: the next look is right.
        monkeypatch.setattr(adapter_module, "CARD_PAUSE", 0.0)
        late = sockdir / "later.sock"
        b = await _node_with_url(cluster, "b", "http://localhost/", uds=late)
        second = AgentServer(HelloWorldExecutor(), "later", uds=late)
        await second.start()
        try:
            cfg = _cfg_file(cluster, b, "b")
            _, out = await _cli(cfg, "status")
            await b.wait(lambda: a2a_of(b).capabilities().agent_card is not None)
            _, out = await _cli(cfg, "status")
            assert "warning" not in out
        finally:
            await second.stop()
    finally:
        await agent.stop()


async def test_a_persons_status_waits_a_second_at_most_for_an_agent_that_is_silent(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = await _node_with_url(cluster, "a", f"http://127.0.0.1:{_unused_port()}/")
    silent = asyncio.Event()

    async def never(_self: Any, *_a: Any, **_kw: Any) -> Any:
        silent.set()
        await asyncio.Future()

    # Nothing but the status's own limit ends the wait.
    monkeypatch.setattr(adapter_module, "CARD_TIMEOUT", 3600.0)
    monkeypatch.setattr(adapter_module.A2ACardResolver, "get_agent_card", never)
    code, out = await _cli(_cfg_file(cluster, a, "a"), "status", "--human")
    assert code == 0
    assert silent.is_set()
    assert "hasn't loaded (nothing usable answers)" in out
