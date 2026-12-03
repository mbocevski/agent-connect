"""One rule for an agent's name (ADR-005 Decision 2), wherever it is given:
the CLI's ``--agent``, the SDK's ``name=`` and the MCP host's ``--agent``
accept and refuse the same names, and resolve them to the same directory."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentconnect.config import ConfigError, named_data_dir
from agentconnect.mcp import default_data_dir as mcp_dir
from agentconnect_sdk import AgentConnectError
from agentconnect_sdk.embedded import default_data_dir as sdk_dir

NAMES = [
    "a",
    "my-agent",
    "Bot_1.2",
    "x" * 64,
    "x" * 65,
    "",
    "-x",
    ".hidden",
    "_x",
    "a b",
    "a/b",
    "ok\n",
    "\nok",
    "é",
    "a" * 63 + "-",
]


def _cli(name: str, environ: dict[str, str]) -> Path | None:
    try:
        return named_data_dir(name, environ)
    except ConfigError:
        return None


def _sdk(name: str, environ: dict[str, str]) -> Path | None:
    try:
        return sdk_dir(name, environ)
    except AgentConnectError:
        return None


def _mcp(name: str, environ: dict[str, str]) -> Path | None:
    try:
        return mcp_dir(name, environ)
    except ConfigError:
        return None


@pytest.mark.parametrize("name", NAMES)
def test_every_host_takes_the_same_names(name: str, tmp_path: Path) -> None:
    environ = {"XDG_DATA_HOME": str(tmp_path), "HOME": str(tmp_path)}
    got = {_cli(name, environ), _sdk(name, environ), _mcp(name, environ)}
    assert len(got) == 1, (name, got)
    (where,) = got
    if where is not None:
        assert where == tmp_path / f"agentconnect-{name}"
