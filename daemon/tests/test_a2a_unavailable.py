"""Unreachable or mismatched local A2A agent: status warning, retries and log."""

from __future__ import annotations

import asyncio
import json
import random
import socket
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock

import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.routing import Route
from typer.testing import CliRunner

from agentconnect import cli
from agentconnect._node_adapter import NodeAdapter
from agentconnect.a2a_adapter import A2AAdapter, A2AOptions, cards
from agentconnect.a2a_adapter import adapter as adapter_module
from agentconnect.a2a_adapter.serve import LoopbackServer
from agentconnect.adapter import Event, GroupView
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
        assert adapter.capabilities().card_unavailable == (f"http://127.0.0.1:{port}", "refused")
    finally:
        await adapter.aclose()


async def test_card_unavailable_logs_after_startup_grace_elapses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "STARTUP_QUIET_SECS", 0.0)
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
            assert a_slow.capabilities().card_unavailable == (
                f"http://127.0.0.1:{slow_srv.port}",
                "timed_out",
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
                assert a_bad.capabilities().card_unavailable == (
                    f"http://127.0.0.1:{srv.port}",
                    "not_agent_card",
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
            assert a_other.capabilities().card_unavailable == (
                other.url.rstrip("/"),
                "other_agent",
            )
        finally:
            await a_other.aclose()
    finally:
        await other.stop()


async def test_member_join_and_facade_send_retry_without_delay_and_one_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
        assert adapter.capabilities().card_unavailable == (agent.url.rstrip("/"), "refused")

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
        assert unavailable == (f"http://127.0.0.1:{port}", "refused")
        err = capsys.readouterr().err
        for secret in ("alice", pw, "secret-path", "tok", "frag"):
            assert secret not in json.dumps(unavailable)
            assert secret not in err
    finally:
        await adapter.aclose()


def test_status_cli_shows_own_card_unavailable_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    msg = (
        "your agent's card at http://127.0.0.1:9999 hasn't loaded (refused); "
        "start the agent or check a2a.local_agent_url"
    )
    payload: dict[str, Any] = {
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
            "endpoint": "http://127.0.0.1:9999",
            "reason": "refused",
            "warning": msg,
        },
    }
    fake_api = MagicMock()
    fake_api.request.return_value = payload
    monkeypatch.setattr(cli, "connect", lambda *_a, **_kw: fake_api)
    runner = CliRunner()

    plain = runner.invoke(cli.app, ["status", "--human"])
    assert plain.exit_code == 0, plain.output
    assert f"warning      {msg}" in plain.output


def test_python_origin_and_cli_match_shared_vectors(monkeypatch: pytest.MonkeyPatch) -> None:
    vectors_path = Path(__file__).resolve().parents[2] / "testdata/runtime-card-unavailable.json"
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
    fake_api = MagicMock()
    monkeypatch.setattr(cli, "connect", lambda *_a, **_kw: fake_api)
    runner = CliRunner()
    for case in vectors["cases"]:
        assert adapter_module._origin(case["url"]) == case["endpoint"], case["name"]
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
        == "refused"
    )
    assert adapter_module._card_reason(A2AError()) == "not_agent_card"
    assert adapter_module._origin("http://[zz::1]:8080/") == "(unparsable)"
    assert adapter_module._origin("http://bad_host:8080/") == "(unparsable)"

    unstarted = A2AAdapter(A2AOptions(local_agent_url="http://127.0.0.1:9/", data_dir=tmp_path))
    assert await unstarted._load_card() is False
    assert await unstarted._fetch_card(quiet=True) is False
    unstarted._try_card_soon()
    unstarted._note_unavailable("refused")
    assert unstarted.capabilities().card_unavailable == ("http://127.0.0.1:9", "refused")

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
            assert a_broken.capabilities().card_unavailable == (
                broken_iface.url.rstrip("/"),
                "not_agent_card",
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
            assert a_inv.capabilities().card_unavailable == (
                good.url.rstrip("/"),
                "not_agent_card",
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
