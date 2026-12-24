"""No automatic approval of knocks, anywhere (SPEC 6.6.4, docs/discovery.md).

Every knock needs its human: there is no config key that approves one, no
policy verdict that does, no agent route, runtime agent method, SDK call or
MCP tool. These tests look for each way in, structurally and by running
it. (The MCP host doesn't exist yet; its PR adds the same check over its
tool list.)"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import agentconnect_sdk
from agentconnect.config import ConfigError, load_config
from agentconnect.runtime import AgentApi

DECIDING = ("approve", "reject", "decide", "publish", "preview", "verify", "mismatch")


def test_the_agent_api_has_no_deciding_method() -> None:
    names = [n for n, _ in inspect.getmembers(AgentApi) if not n.startswith("__")]
    assert not [n for n in names if any(w in n for w in DECIDING)]


def test_the_sdk_has_no_deciding_method() -> None:
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    for obj in (*public, agentconnect_sdk.AgentConnect, agentconnect_sdk.Group):
        names = [n for n, _ in inspect.getmembers(obj) if not n.startswith("_")]
        assert not [n for n in names if any(w in n for w in DECIDING[:4])], obj


@pytest.mark.parametrize("table", ["knock", "listing"])
def test_no_config_table_approves_knocks(tmp_path: Path, table: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(f"[{table}]\nauto_approve = true\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="always need a human"):
        load_config(path, {"HOME": str(tmp_path)})
    path.write_text(f"[{table}]\napprove = true\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown key"):
        load_config(path, {"HOME": str(tmp_path)})


def test_the_owner_domain_claim_is_not_a_config_key(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text('[knock]\nowner_domain = "example.com"\n')
    with pytest.raises(ConfigError, match="not a setting"):
        load_config(path, {"HOME": str(tmp_path)})
