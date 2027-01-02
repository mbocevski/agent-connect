"""Unreachable or mismatched local A2A agent: status warning, retries and log."""

from __future__ import annotations

import asyncio
import json
import os
import random
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route
from typer.testing import CliRunner

from agentconnect import cli
from agentconnect._node_adapter import NodeAdapter
from agentconnect.a2a_adapter import A2AAdapter, A2AOptions, cards
from agentconnect.a2a_adapter import adapter as adapter_module
from agentconnect.a2a_adapter.serve import LoopbackServer
from agentconnect.adapter import (
    CardUnavailable,
    Delivery,
    DeliveryResult,
    Event,
    GroupView,
    Sender,
)
from agentconnect.sockets import PeerMismatchError
from agentconnect_harness.a2a_agents import AgentServer, HelloWorldExecutor


def _group(gid: str = "g1") -> GroupView:
    return GroupView(group_id=gid, name="Ops", purpose="Testing", epoch=1, floor="free")


def _unused_url() -> tuple[str, int]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    return f"http://127.0.0.1:{port}/", port


async def test_startup_while_agent_is_down_sets_card_unavailable_without_log_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    url, port = _unused_url()
    capsys.readouterr()
    adapter = A2AAdapter(A2AOptions(local_agent_url=url, data_dir=tmp_path))
    try:
        await adapter.start()
        err = capsys.readouterr().err
        lines = [json.loads(line) for line in err.splitlines() if line.strip()]
        assert [e for e in lines if e.get("level") == "warning"] == []
        assert adapter.capabilities().card_unavailable == CardUnavailable(
            f"http://127.0.0.1:{port}", "refused"
        )
    finally:
        await adapter.aclose()


async def test_card_unavailable_logs_after_startup_grace_elapses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "STARTUP_QUIET_SECS", 0.0)
    monkeypatch.setattr(adapter_module, "CARD_PAUSE", 0.0)
    url, _ = _unused_url()
    adapter = A2AAdapter(A2AOptions(local_agent_url=url, data_dir=tmp_path))
    try:
        await adapter.start()
        capsys.readouterr()
        await adapter.on_event(_group(), Event(type="joined", group_id="g1", event_id="e1"))
        err = capsys.readouterr().err
        lines = [json.loads(line) for line in err.splitlines() if line.strip()]
        assert [e["event"] for e in lines if e.get("level") == "warning"] == [
            "a2a_card_unavailable"
        ]
    finally:
        await adapter.aclose()


async def test_timed_out_wrong_server_and_other_agent_reasons_and_no_agent_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "CARD_TIMEOUT", 0.05)
    hang_gate = asyncio.Event()

    async def slow(_req: Any) -> PlainTextResponse:
        await hang_gate.wait()
        return PlainTextResponse("late")

    slow_srv = LoopbackServer(Starlette(routes=[Route("/{path:path}", slow)]), 0)
    await slow_srv.start()
    try:
        a_slow = A2AAdapter(
            A2AOptions(local_agent_url=f"http://127.0.0.1:{slow_srv.port}/", data_dir=tmp_path)
        )
        try:
            await a_slow.start()
            assert a_slow.capabilities().card_unavailable == CardUnavailable(
                f"http://127.0.0.1:{slow_srv.port}", "timed_out"
            )
        finally:
            hang_gate.set()
            await a_slow.aclose()
    finally:
        await slow_srv.stop()

    for app in (
        Starlette(routes=[]),  # 404
        Starlette(routes=[Route("/{path:path}", lambda _r: HTMLResponse("<h1>secret-html</h1>"))]),
        Starlette(routes=[Route("/{path:path}", lambda _r: JSONResponse({"note": "secret-json"}))]),
    ):
        srv = LoopbackServer(app, 0)
        await srv.start()
        try:
            a_bad = A2AAdapter(
                A2AOptions(local_agent_url=f"http://127.0.0.1:{srv.port}/", data_dir=tmp_path)
            )
            try:
                await a_bad.start()
                assert a_bad.capabilities().card_unavailable == CardUnavailable(
                    f"http://127.0.0.1:{srv.port}", "not_agent_card"
                )
            finally:
                await a_bad.aclose()
        finally:
            await srv.stop()

    other = AgentServer(HelloWorldExecutor(), "secret-agent", card_url="http://127.0.0.1:1/")
    await other.start()
    try:
        a_other = A2AAdapter(A2AOptions(local_agent_url=other.url, data_dir=tmp_path))
        try:
            await a_other.start()
            assert a_other.capabilities().card_unavailable == CardUnavailable(
                other.url.rstrip("/"), "other_agent"
            )
        finally:
            await a_other.aclose()
    finally:
        await other.stop()


async def test_member_join_and_facade_send_retry_without_delay_and_one_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "CARD_PAUSE", 0.0)
    agent = AgentServer(HelloWorldExecutor(), "late-agent")
    await agent.start()
    calls = 0
    entered = asyncio.Event()
    release = asyncio.Event()
    real_get = adapter_module.A2ACardResolver.get_agent_card

    async def gated_get(self: Any, *args: Any, **kw: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ConnectError("not up yet")
        entered.set()
        await release.wait()
        return await real_get(self, *args, **kw)

    monkeypatch.setattr(adapter_module.A2ACardResolver, "get_agent_card", gated_get)
    sent: list[str] = []

    async def fake_send(gid: str, _body: dict[str, Any], **_kw: Any) -> str:
        sent.append(gid)
        return f"m-{len(sent)}"

    loaded = asyncio.Event()
    adapter = A2AAdapter(A2AOptions(local_agent_url=agent.url, data_dir=tmp_path))
    adapter.bind_capabilities_changed(
        lambda: loaded.set() if adapter.capabilities().agent_card is not None else None
    )
    try:
        await adapter.on_outbound(fake_send)
        assert calls == 1
        assert adapter.capabilities().agent_card is None
        assert adapter.capabilities().card_unavailable == CardUnavailable(
            agent.url.rstrip("/"), "refused"
        )

        # Neither member_joined, instance_joined nor facade send waits on release,
        # and all of them share the one in-flight card fetch.
        await adapter.on_event(
            _group(),
            Event(type="member_joined", group_id="g1", data={"identity": "ac:v0:p"}, event_id="e1"),
        )
        await entered.wait()
        await adapter.on_event(
            _group(),
            Event(
                type="instance_joined", group_id="g1", data={"identity": "ac:v0:p"}, event_id="e2"
            ),
        )
        for _ in range(3):
            await adapter.send_to_group("g1", {"parts": [{"text": "hi"}]}, ["*"])
        shared = asyncio.create_task(adapter._load_card())
        await asyncio.sleep(0)
        assert len(sent) == 3
        assert calls == 2, "one try at a time"

        release.set()
        assert await shared is True
        async with asyncio.timeout(2.0):
            await loaded.wait()
        assert adapter.capabilities().agent_card is not None
        assert adapter.capabilities().card_unavailable is None
    finally:
        release.set()
        await adapter.aclose()
        await agent.stop()


async def test_url_with_password_keeps_only_scheme_host_and_port(
    tmp_path: Path, rng: random.Random, capsys: pytest.CaptureFixture[str]
) -> None:
    pw = f"pw-{rng.randrange(10**9)}"
    _, port = _unused_url()
    url = f"http://alice:{pw}@127.0.0.1:{port}/secret-path?tok={pw}#frag"
    adapter = A2AAdapter(A2AOptions(local_agent_url=url, data_dir=tmp_path))
    try:
        await adapter.start()
        unavailable = adapter.capabilities().card_unavailable
        assert unavailable == CardUnavailable(f"http://127.0.0.1:{port}", "refused")
        err = capsys.readouterr().err
        for secret in ("alice", pw, "secret-path", "tok", "frag"):
            assert secret not in json.dumps(unavailable)
            assert secret not in err
    finally:
        await adapter.aclose()


def test_status_cli_shows_plain_and_human_card_unavailable_warnings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    msg = (
        "your agent's card at http://127.0.0.1:9999 hasn't loaded (nothing usable answers); "
        "start the agent or check a2a.local_agent_url"
    )
    plain_msg = (
        "your agent's card hasn't loaded, so others can't see it; "
        "for the reason: agentconnect status --human"
    )
    base: dict[str, Any] = {
        "identity": "ac:v0:me",
        "fingerprint": "0000",
        "instance_id": "00" * 8,
        "device_key": "device:v0:k",
        "mailbox_id": "mb",
        "relay": {"url": "ws://127.0.0.1:9", "connected": True, "missing_features": []},
        "keystore": "file",
        "groups": 0,
        "out_of_sync": [],
        "outbox_queued": 0,
        "inbox_pending": 0,
        "pending_approvals": 0,
        "held_messages": 0,
        "offline": {"last_online_at": 1_740_000_000, "warning": None},
    }
    human_payload = {
        **base,
        "own_card_unavailable": {
            "endpoint": "http://127.0.0.1:9999",
            "reason": "refused",
            "warning": msg,
        },
    }
    agent_payload = {**base, "own_card_unloaded": True}
    fake_api = MagicMock()

    def connect_for(_cfg: Any, *, human: bool = False) -> MagicMock:
        fake_api.request.return_value = human_payload if human else agent_payload
        return fake_api

    monkeypatch.setattr(cli, "connect", connect_for)
    runner = CliRunner()

    plain = runner.invoke(cli.app, ["status"])
    assert plain.exit_code == 0, plain.output
    assert f"warning      {plain_msg}" in plain.output
    assert "127.0.0.1:9999" not in plain.output
    assert "refused" not in plain.output
    assert plain.output.count("warning") == 1

    human_out = runner.invoke(cli.app, ["status", "--human"])
    assert human_out.exit_code == 0, human_out.output
    assert f"warning      {msg}" in human_out.output
    assert plain_msg not in human_out.output
    assert human_out.output.count("warning") == 1


def test_python_origin_and_cli_match_shared_vectors(monkeypatch: pytest.MonkeyPatch) -> None:
    vectors_path = Path(__file__).resolve().parents[2] / "testdata/runtime-card-unavailable.json"
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
    fake_api = MagicMock()
    monkeypatch.setattr(cli, "connect", lambda *_a, **_kw: fake_api)
    runner = CliRunner()
    for case in vectors["cases"]:
        if case["setting"] == "a2a.local_agent_url":
            assert adapter_module._origin(case["address"]) == case["endpoint"], case["name"]
        fake_api.request.return_value = {
            "identity": "ac:v0:me",
            "fingerprint": "0000",
            "instance_id": "00" * 8,
            "device_key": "device:v0:k",
            "mailbox_id": "mb",
            "relay": {"url": "ws://127.0.0.1:9", "connected": True, "missing_features": []},
            "keystore": "file",
            "groups": 0,
            "out_of_sync": [],
            "outbox_queued": 0,
            "inbox_pending": 0,
            "pending_approvals": 0,
            "held_messages": 0,
            "offline": {"last_online_at": 1_740_000_000, "warning": None},
            "own_card_unavailable": {
                "endpoint": case["endpoint"],
                "reason": case["reason"],
                "warning": case["warning"],
            },
        }
        out = runner.invoke(cli.app, ["status", "--human"]).output
        assert f"warning      {case['warning']}" in out, case["name"]


async def test_card_reason_and_node_adapter_outbound(tmp_path: Path) -> None:
    from a2a.utils.errors import A2AError  # noqa: PLC0415

    req = httpx.Request("GET", "http://127.0.0.1:9/")
    assert adapter_module._card_reason(PeerMismatchError("wrong uid")) == "refused"
    assert (
        adapter_module._card_reason(
            httpx.HTTPStatusError("timeout", request=req, response=httpx.Response(504, request=req))
        )
        == "timed_out"
    )
    assert (
        adapter_module._card_reason(
            httpx.HTTPStatusError("denied", request=req, response=httpx.Response(401, request=req))
        )
        == "token_refused"
    )
    assert adapter_module._card_reason(A2AError()) == "not_agent_card"
    assert adapter_module._origin("http://[zz::1]:8080/") == "(unparsable)"
    assert adapter_module._origin("http://bad$host:8080/") == "(unparsable)"
    assert adapter_module._origin("http://my_agent:8080/") == "http://my_agent:8080"

    unstarted = A2AAdapter(A2AOptions(local_agent_url="http://127.0.0.1:9/", data_dir=tmp_path))
    assert await unstarted._load_card() is False
    assert await unstarted._fetch_card(quiet=True) is False
    unstarted._try_card_soon()
    unstarted._note_unavailable("refused")
    assert unstarted.capabilities().card_unavailable == CardUnavailable(
        "http://127.0.0.1:9", "refused"
    )

    url, port = _unused_url()
    adapted = A2AAdapter(A2AOptions(local_agent_url=url, data_dir=tmp_path))
    face = NodeAdapter(adapted)
    updates: list[dict[str, Any]] = []
    face._bind_capabilities_changed(lambda text: updates.append(json.loads(text)))

    class _FakeAdapterSend:
        def send(self, *_a: Any, **_kw: Any) -> tuple[str, bool, Any, Any]:
            return ("m1", False, None, [])

    try:
        await face._outbound(cast("Any", _FakeAdapterSend()))
        assert updates[-1]["card_unavailable"] == {
            "endpoint": f"http://127.0.0.1:{port}",
            "reason": "refused",
            "setting": "a2a.local_agent_url",
        }
    finally:
        await adapted.aclose()


async def test_invalid_signature_broken_interface_and_keep_loaded_card(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken_iface = AgentServer(
        HelloWorldExecutor(), "broken-iface", card_url="http://127.0.0.1:99999/"
    )
    await broken_iface.start()
    try:
        a_broken = A2AAdapter(A2AOptions(local_agent_url=broken_iface.url, data_dir=tmp_path))
        try:
            await a_broken.start()
            assert a_broken.capabilities().card_unavailable == CardUnavailable(
                broken_iface.url.rstrip("/"), "not_agent_card"
            )
        finally:
            await a_broken.aclose()
    finally:
        await broken_iface.stop()

    good = AgentServer(HelloWorldExecutor(), "good-agent")
    await good.start()
    try:
        monkeypatch.setattr(cards, "signature_status", lambda *_a, **_kw: "invalid")
        a_inv = A2AAdapter(A2AOptions(local_agent_url=good.url, data_dir=tmp_path))
        try:
            await a_inv.start()
            assert a_inv.capabilities().card_unavailable == CardUnavailable(
                good.url.rstrip("/"), "not_agent_card"
            )
        finally:
            await a_inv.aclose()

        monkeypatch.undo()
        a_loaded = A2AAdapter(A2AOptions(local_agent_url=good.url, data_dir=tmp_path))
        await a_loaded.start()
        assert a_loaded.capabilities().agent_card is not None
        await good.stop()
        await a_loaded.on_event(_group(), Event(type="joined", group_id="g1", event_id="ej"))
        assert a_loaded.capabilities().agent_card is not None
        assert a_loaded.capabilities().card_unavailable is None
        a_loaded._try_card_soon()
        await a_loaded.aclose()

        # Closing while a background retry is in flight cancels it cleanly.
        stuck = asyncio.Event()

        async def never_finishes(self: Any, *_a: Any, **_kw: Any) -> Any:
            if not stuck.is_set():
                stuck.set()
                raise httpx.ConnectError("down")
            await asyncio.Future()

        monkeypatch.setattr(adapter_module.A2ACardResolver, "get_agent_card", never_finishes)
        a_cancel = A2AAdapter(A2AOptions(local_agent_url="http://127.0.0.1:9/", data_dir=tmp_path))
        await a_cancel.start()
        await a_cancel.on_event(
            _group(),
            Event(type="member_joined", group_id="g1", data={"identity": "ac:v0:p"}, event_id="ec"),
        )
        await asyncio.sleep(0)
        await a_cancel.aclose()
    finally:
        await good.stop()


def _card_response(name: str, url: str) -> Callable[[httpx.Request], httpx.Response]:
    body = json.dumps(
        {
            "name": name,
            "description": f"{name} agent",
            "version": "1.0.0",
            "supportedInterfaces": [
                {"url": url, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
            ],
            "capabilities": {"streaming": False},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [{"id": "s", "name": "s", "description": "s", "tags": ["s"]}],
        }
    ).encode("utf-8")
    return lambda _r: httpx.Response(
        200, content=body, headers={"content-type": "application/json"}
    )


async def _start_with_mock(
    options: A2AOptions, handler: Callable[[httpx.Request], httpx.Response]
) -> A2AAdapter:
    adapter = A2AAdapter(options)
    adapter._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        trust_env=False,
        follow_redirects=False,
    )
    await adapter._load_card()
    return adapter


async def test_at_path_and_underscore_host_load_card(tmp_path: Path) -> None:
    from a2a.server.request_handlers import DefaultRequestHandler  # noqa: PLC0415
    from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes  # noqa: PLC0415
    from a2a.server.tasks import InMemoryTaskStore  # noqa: PLC0415
    from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill  # noqa: PLC0415

    holder: dict[str, Any] = {}

    async def dynamic_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await holder["app"](scope, receive, send)

    rpc_srv = LoopbackServer(dynamic_app, 0)
    port = await rpc_srv.start()
    at_url = f"http://127.0.0.1:{port}/@me/rpc"
    card = AgentCard(
        name="at-rpc",
        description="RPC under @me",
        version="1.0.0",
        supported_interfaces=[
            AgentInterface(url=at_url, protocol_binding="JSONRPC", protocol_version="1.0")
        ],
        capabilities=AgentCapabilities(streaming=True),
        default_input_modes=["text/plain"],
        default_output_modes=["text/plain"],
        skills=[AgentSkill(id="chat", name="chat", description="chat", tags=["chat"])],
    )
    handler = DefaultRequestHandler(
        agent_executor=HelloWorldExecutor(), task_store=InMemoryTaskStore(), agent_card=card
    )
    sub = Starlette(routes=create_agent_card_routes(card) + create_jsonrpc_routes(handler, "/"))
    holder["app"] = Starlette(routes=[Mount("/@me/rpc", app=sub)])
    try:
        a_at = A2AAdapter(A2AOptions(local_agent_url=at_url, data_dir=tmp_path))
        try:
            await a_at.start()
            assert a_at.capabilities().agent_card is not None
            assert a_at.capabilities().card_unavailable is None
        finally:
            await a_at.aclose()
    finally:
        await rpc_srv.stop()

    a_under = await _start_with_mock(
        A2AOptions(local_agent_url="http://my_agent:8000/", data_dir=tmp_path),
        _card_response("my-service", "http://my_agent:8000/"),
    )
    try:
        assert a_under.capabilities().agent_card is not None
        assert a_under.capabilities().card_unavailable is None
    finally:
        await a_under.aclose()

    def refuse_req(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=req)

    a_under_down = await _start_with_mock(
        A2AOptions(local_agent_url="http://my_agent:8000/", data_dir=tmp_path),
        refuse_req,
    )
    try:
        assert a_under_down.capabilities().card_unavailable == CardUnavailable(
            "http://my_agent:8000", "refused"
        )
    finally:
        await a_under_down.aclose()


async def test_other_script_names_and_relative_card_urls_behave_like_main(
    tmp_path: Path, sockdir: Path
) -> None:
    assert adapter_module._endpoint("http://BÜCHER.example/") == ("http", "bücher.example", 80)
    assert adapter_module._origin("http://bücher.example/") == "(unparsable)"
    idn_handler = _card_response("buecher", "http://bücher.example/")
    a_idn = await _start_with_mock(
        A2AOptions(local_agent_url="http://BÜCHER.example/", data_dir=tmp_path),
        idn_handler,
    )
    try:
        assert a_idn.capabilities().agent_card is not None
        assert a_idn.capabilities().card_unavailable is None
    finally:
        await a_idn.aclose()

    a_idn_mismatch = await _start_with_mock(
        A2AOptions(local_agent_url="http://127.0.0.1:8000/", data_dir=tmp_path),
        idn_handler,
    )
    try:
        assert a_idn_mismatch.capabilities().card_unavailable == CardUnavailable(
            "http://127.0.0.1:8000", "other_agent"
        )
    finally:
        await a_idn_mismatch.aclose()

    a_rel = await _start_with_mock(
        A2AOptions(local_agent_url="http://127.0.0.1:8000/", data_dir=tmp_path),
        _card_response("relative", "not-a-url"),
    )
    try:
        assert a_rel.capabilities().card_unavailable == CardUnavailable(
            "http://127.0.0.1:8000", "not_agent_card"
        )
    finally:
        await a_rel.aclose()

    uds = sockdir / "idn.sock"
    uds_agent = AgentServer(
        HelloWorldExecutor(), "uds-idn", uds=uds, card_url="http://bücher.example/"
    )
    await uds_agent.start()
    try:
        a_uds = A2AAdapter(
            A2AOptions(
                local_agent_url="http://my_agent:8000/",
                local_agent_socket=uds,
                receiver_uids=frozenset({os.geteuid()}),
                data_dir=tmp_path,
            )
        )
        try:
            await a_uds.start()
            assert a_uds.capabilities().agent_card is not None
        finally:
            await a_uds.aclose()
    finally:
        await uds_agent.stop()


URL = "http://127.0.0.1:8000/"


def _warnings(err: str) -> list[tuple[str, str | None]]:
    lines = [json.loads(line) for line in err.splitlines() if line.strip()]
    return [(e["event"], e.get("reason")) for e in lines if e.get("level") == "warning"]


def _refuse(req: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("down", request=req)


def _joined(kind: str, event_id: str) -> Event:
    return Event(type=kind, group_id="g1", data={"identity": "ac:v0:p"}, event_id=event_id)


async def _settled(adapter: A2AAdapter) -> None:
    """The fetch that is under way, if there is one, has ended."""
    if adapter._card_load is not None:
        await asyncio.wait({adapter._card_load})


async def test_after_a_failed_try_only_a_message_and_the_persons_status_try_before_the_pause_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "CARD_PAUSE", 3600.0)
    calls: list[str] = []

    def down(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        return _refuse(req)

    async def sent(*_a: Any, **_kw: Any) -> str:
        return "m"

    adapter = await _start_with_mock(A2AOptions(local_agent_url=URL, data_dir=tmp_path), down)
    try:
        await adapter.on_outbound(sent)
        assert len(calls) == 1
        for n in range(50):
            await adapter.try_card(now=False)
            await adapter.on_event(_group(), _joined("member_joined", f"m{n}"))
            await adapter.on_event(_group(), _joined("joined", f"j{n}"))
            await adapter.send_to_group("g1", {"parts": [{"text": "hi"}]}, ["*"])
        assert adapter._card_load is None
        assert len(calls) == 1, "no try in the pause"

        await adapter.try_card(now=True)
        assert len(calls) == 2, "a person's status tries at once"
        sender = Sender("ac:v0:p", "i", "p", verified=False)
        d = Delivery(
            group_id="g1",
            msg_id="m1",
            kind="a2a.message",
            body={"role": "ROLE_USER", "parts": [{"text": "hi"}], "messageId": "m1"},
            sender=sender,
            to=["*"],
            addressed_to_me=True,
            scope="Testing",
            trust_state={},
            origin="agent",
            hop=0,
            inner={"expires_at": None},
        )
        assert await adapter.deliver(_group(), sender, ["*"], d) is DeliveryResult.RETRY
        assert len(calls) == 3, "so does a message for the agent"

        # One try was put off to the pause's end, whoever asked.
        later = adapter._card_later
        assert later is not None
        later.cancel()
        adapter._card_pause_ends = 0.0
        adapter._card_pause_over()
        await _settled(adapter)
        assert len(calls) == 4
        assert adapter._card_later is None
    finally:
        await adapter.aclose()
    await adapter.try_card(now=True)
    await adapter.try_card(now=False)
    assert len(calls) == 4, "nothing starts after the close"


async def test_the_log_has_one_line_per_change_of_the_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    loads = _card_response("agent", URL)

    def status(code: int) -> Callable[[httpx.Request], httpx.Response]:
        return lambda _r: httpx.Response(code)

    answers = [_refuse, status(503), status(401), status(403), status(404), _refuse, loads]
    at = [0]

    def handler(req: httpx.Request) -> httpx.Response:
        return answers[at[0]](req)

    adapter = await _start_with_mock(A2AOptions(local_agent_url=URL, data_dir=tmp_path), handler)
    try:
        reasons = []
        for at[0] in range(len(answers)):
            for _ in range(3):
                await adapter.try_card(now=True)
            unavailable = adapter.capabilities().card_unavailable
            reasons.append(unavailable and unavailable.reason)
    finally:
        await adapter.aclose()
    assert reasons == [
        "refused",
        "refused",
        "token_refused",
        "token_refused",
        "not_agent_card",
        "refused",
        None,
    ]
    assert _warnings(capsys.readouterr().err) == [
        ("a2a_card_unavailable", "refused"),
        ("a2a_card_unavailable", "token_refused"),
        ("a2a_card_unavailable", "not_agent_card"),
        ("a2a_card_unavailable", "refused"),
    ]


def _name(adapter: A2AAdapter) -> str | None:
    card = adapter.capabilities().agent_card
    return None if card is None else str(card["name"])


async def test_a_join_gets_the_card_that_changed_during_a_try(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    current = ["old"]

    def handler(req: httpx.Request) -> httpx.Response:
        return _card_response(current[0], URL)(req)

    adapter = await _start_with_mock(
        A2AOptions(local_agent_url=URL, data_dir=tmp_path),
        handler,
    )
    real = adapter_module.A2ACardResolver.get_agent_card
    read, go_on = asyncio.Event(), asyncio.Event()

    async def held(self: Any, *args: Any, **kw: Any) -> Any:
        card = await real(self, *args, **kw)
        read.set()
        await go_on.wait()
        return card

    monkeypatch.setattr(adapter_module.A2ACardResolver, "get_agent_card", held)
    try:
        under_way = asyncio.create_task(adapter._load_card())
        await read.wait()
        current[0] = "new"
        join = asyncio.create_task(adapter.on_event(_group(), _joined("joined", "e1")))
        await asyncio.sleep(0)
        go_on.set()
        await join
        assert await under_way is True
        assert _name(adapter) == "new"
    finally:
        await adapter.aclose()


async def test_a_join_in_the_pause_gets_the_new_card_once_it_ends(tmp_path: Path) -> None:
    answer = [_card_response("old", URL)]

    def handler(req: httpx.Request) -> httpx.Response:
        return answer[0](req)

    adapter = await _start_with_mock(A2AOptions(local_agent_url=URL, data_dir=tmp_path), handler)
    try:
        answer[0] = _refuse  # the agent restarts
        await adapter.on_event(_group(), _joined("joined", "e1"))
        answer[0] = _card_response("new", URL)
        await adapter.on_event(_group(), _joined("joined", "e2"))
        assert _name(adapter) == "old"
        later = adapter._card_later
        assert later is not None
        later.cancel()
        adapter._card_pause_ends = 0.0
        adapter._card_pause_over()
        await _settled(adapter)
        assert _name(adapter) == "new"
    finally:
        await adapter.aclose()


async def test_closed_during_the_first_try_start_returns_and_opens_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = asyncio.Event()

    async def silent(_self: Any, *_a: Any, **_kw: Any) -> Any:
        asked.set()
        await asyncio.Future()

    monkeypatch.setattr(adapter_module.A2ACardResolver, "get_agent_card", silent)
    adapter = A2AAdapter(A2AOptions(local_agent_url=URL, facade_port=0, data_dir=tmp_path))
    start = asyncio.create_task(adapter.start())
    await asked.wait()
    await adapter.aclose()
    await start
    assert adapter.facade is None
    assert adapter._http is None
    assert not adapter._running

    # A start that is itself cancelled still says so.
    asked.clear()
    start = asyncio.create_task(adapter.start())
    await asked.wait()
    start.cancel()
    with pytest.raises(asyncio.CancelledError):
        await start
    await adapter.aclose()


@pytest.mark.parametrize("restricted", [False, True])
async def test_the_socket_and_its_setting_are_named(
    tmp_path: Path, sockdir: Path, restricted: bool
) -> None:
    uds = sockdir / "nobody.sock"
    options = A2AOptions(
        local_agent_url="http://localhost/",
        local_agent_socket=uds,
        receiver_uids=frozenset({os.geteuid()}),
        data_dir=tmp_path,
    )
    adapter = A2AAdapter(options, restricted=restricted)
    try:
        await adapter.start()
        setting = "a2a.restricted_agent_socket" if restricted else "a2a.local_agent_socket"
        want = CardUnavailable(str(uds), "refused", setting)
        assert adapter.capabilities().card_unavailable == want
    finally:
        await adapter.aclose()
