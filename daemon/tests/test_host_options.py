"""A host's ``Options`` never choose the runtime's keys outside the test
build: ``testing`` derives them from a seed and ``keyring_backend`` hands in
their storage, so the SDK's embedded host and the MCP server refuse both
unless ``agentconnect_core`` is the test-hooks build."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import agentconnect.runtime.runtime as runtime_module
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.mcp.backend import HostBackend
from agentconnect.mcp.server import McpServer
from agentconnect.runtime import Options, host_options
from agentconnect_sdk.embedded import EmbeddedHost

CHOOSING = [
    pytest.param({"testing": "seeded"}, id="testing"),
    pytest.param({"keyring_backend": object()}, id="keyring_backend"),
]


def _options(rng: Any, fields: dict[str, Any]) -> Options:
    if fields.get("testing") == "seeded":
        fields = {**fields, "testing": Seeded(rng.getrandbits(63))}
    return Options(**fields)


def _config(tmp_path: Path) -> Config:
    return Config(
        relay_url="wss://relay.example.org/v0/ws",
        relay_host="relay.example.org",
        data_dir=tmp_path / "data",
    )


@pytest.fixture
def release_build(monkeypatch: pytest.MonkeyPatch) -> None:
    """What a release wheel answers: no test hooks."""
    monkeypatch.setattr(runtime_module, "test_hooks_build", lambda: False)


@pytest.mark.parametrize("fields", CHOOSING)
def test_the_test_build_takes_options_that_choose_the_keys(
    rng: Any, fields: dict[str, Any]
) -> None:
    options = _options(rng, fields)
    assert host_options(options) is options


@pytest.mark.usefixtures("release_build")
def test_a_release_build_takes_plain_options() -> None:
    assert host_options(None) == Options()
    plain = Options(lock_owner="mcp")
    assert host_options(plain) is plain


@pytest.mark.usefixtures("release_build")
@pytest.mark.parametrize("fields", CHOOSING)
async def test_a_release_build_refuses_them_on_every_host(
    rng: Any, tmp_path: Path, fields: dict[str, Any]
) -> None:
    config, options = _config(tmp_path), _options(rng, fields)
    refused = "for tests only: they need the test-hooks build"
    with pytest.raises(ValueError, match=refused):
        host_options(options)
    with pytest.raises(ValueError, match=refused):
        EmbeddedHost(config, options=options)
    with pytest.raises(ValueError, match=refused):
        McpServer(config, options=options)
    with pytest.raises(ValueError, match=refused):
        await HostBackend.start(config, FakeClock(), options=options)
    # Refused before anything was opened.
    assert not config.data_dir.exists()
