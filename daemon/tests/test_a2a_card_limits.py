"""Own Agent Card limit warnings at ``a2a_card_loaded`` and in ``status``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from agentconnect import cli
from agentconnect.a2a_adapter import A2AAdapter, A2AOptions
from agentconnect_harness.a2a_agents import AgentServer, HelloWorldExecutor

TOO_LARGE = (
    "own Agent Card won't be sent (skills: 30, at most 16); "
    "shorten it in your agent, then restart AgentConnect"
)
MALFORMED = (
    "own Agent Card won't be sent: it is malformed (for example a blank name, or a field named "
    "`parts`); correct it in your agent, then restart AgentConnect"
)


async def test_a2a_card_loaded_warns_when_card_exceeds_runtime_limits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    skills = [f"skill-{i}" for i in range(30)]
    server = AgentServer(HelloWorldExecutor(), "thirty-skills", skills=skills)
    await server.start()
    try:
        capsys.readouterr()
        adapter = A2AAdapter(A2AOptions(local_agent_url=server.url, data_dir=tmp_path))
        try:
            await adapter.start()
            err = capsys.readouterr().err
            lines = [json.loads(line) for line in err.splitlines() if line.strip()]
            loaded = [entry for entry in lines if entry.get("event") == "a2a_card_loaded"]
            assert len(loaded) == 1
            assert loaded[0]["skills"] == 30
            warned = [entry for entry in lines if entry.get("event") == "a2a_card_over_limit"]
            assert len(warned) == 1
            assert warned[0]["level"] == "warning"
            assert (warned[0]["limit"], warned[0]["value"], warned[0]["max"]) == ("skills", 30, 16)
            assert warned[0]["warning"] == TOO_LARGE
            assert "thirty-skills" not in err
            # Nothing is cut from the card silently.
            card_json = adapter.capabilities().agent_card
            assert card_json is not None
            assert len(card_json["skills"]) == 30
        finally:
            await adapter.aclose()
    finally:
        await server.stop()


async def test_a2a_card_loaded_warns_when_the_card_is_malformed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    server = AgentServer(HelloWorldExecutor(), "  ", skills=["private-skill"])
    await server.start()
    try:
        adapter = A2AAdapter(A2AOptions(local_agent_url=server.url, data_dir=tmp_path))
        try:
            capsys.readouterr()
            await adapter.start()
            err = capsys.readouterr().err
            lines = [json.loads(line) for line in err.splitlines() if line.strip()]
            (warned,) = [entry for entry in lines if entry.get("event") == "a2a_card_malformed"]
            assert (warned["level"], warned["warning"]) == ("warning", MALFORMED)
            assert "private-skill" not in err
        finally:
            await adapter.aclose()
    finally:
        await server.stop()


def test_status_cli_shows_own_card_refused_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    status_payload: dict[str, Any] = {
        "identity": "ac:v0:me",
        "fingerprint": "0000",
        "instance_id": "00" * 8,
        "device_key": "device:v0:k",
        "mailbox_id": "mb",
        "relay": {"url": "ws://127.0.0.1:9", "connected": True, "missing_features": []},
        "keystore": "file",
        "groups": 1,
        "out_of_sync": [],
        "outbox_queued": 0,
        "inbox_pending": 0,
        "pending_approvals": 0,
        "held_messages": 0,
        "offline": {"last_online_at": 1_740_000_000, "warning": None},
        "own_card_refused": {
            "limit": "skills",
            "value": 30,
            "max": 16,
            "warning": TOO_LARGE,
        },
    }
    fake_api = MagicMock()
    fake_api.request.return_value = status_payload
    monkeypatch.setattr(cli, "connect", lambda *_a, **_kw: fake_api)
    runner = CliRunner()

    plain = runner.invoke(cli.app, ["status"])
    assert plain.exit_code == 0, plain.output
    assert f"warning      {TOO_LARGE}" in plain.output

    as_json = runner.invoke(cli.app, ["status", "--json"])
    assert as_json.exit_code == 0, as_json.output
    parsed = json.loads(as_json.output)
    assert parsed["own_card_refused"] == {
        "limit": "skills",
        "value": 30,
        "max": 16,
        "warning": TOO_LARGE,
    }
