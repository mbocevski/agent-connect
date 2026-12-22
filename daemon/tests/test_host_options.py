"""A host's ``Options`` set no test seam outside the test build: ``testing``
derives the keys from a seed, ``keyring_backend`` hands in their storage,
``owner_fetcher`` decides what an owner-domain check sees, and the transports
and the door lifetime replace what the config sets. The MCP server refuses
each unless ``agentconnect_core`` is the test-hooks build; only
``lock_owner`` and ``backoff_rng`` are a host's to set. (The SDK's embedded
host: ``sdk/python/tests/test_embedded.py``.)"""

from __future__ import annotations

import dataclasses
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any, override

import pytest

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigSource
from agentconnect.identity import Seeded
from agentconnect.mcp.backend import HostBackend
from agentconnect.mcp.server import McpServer
from agentconnect.runtime import Options, host_options

#: Every test seam, set to something other than its default.
SEAMS: dict[str, Callable[[random.Random], Any]] = {
    "testing": lambda rng: Seeded(rng.getrandbits(63)),
    "keyring_backend": lambda _rng: object(),
    "directory_transport": lambda _rng: object(),
    "relay_transport": lambda _rng: object(),
    "owner_fetcher": lambda _rng: object(),
    "door_lifetime_secs": lambda _rng: 60,
}


class _ReleaseNode:
    """``agentconnect_core.Node`` as a release wheel has it: no test hooks."""


@pytest.fixture
def release_build(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ac, "Node", _ReleaseNode)


def _config(tmp_path: Path) -> Config:
    return Config(
        relay_url="wss://relay.example.org/v0/ws",
        relay_host="relay.example.org",
        data_dir=tmp_path / "data",
    )


def test_every_field_but_the_hosts_two_is_a_seam_unset_by_default() -> None:
    names = {f.name for f in dataclasses.fields(Options)}
    assert names == {*SEAMS, "lock_owner", "backoff_rng"}
    assert all(getattr(Options(), name) is None for name in SEAMS)


class _LikeNone:
    """A seam that claims to equal its unset default."""

    @override
    def __eq__(self, other: object) -> bool:
        return other is None or other is self

    @override
    def __hash__(self) -> int:
        return 0


def test_a_seam_claiming_to_be_unset_is_still_refused(release_build: None) -> None:
    del release_build
    with pytest.raises(ValueError, match=r"^Options\.owner_fetcher: "):
        host_options(Options(owner_fetcher=_LikeNone()))


@pytest.mark.parametrize("seam", sorted(SEAMS))
def test_the_test_build_takes_every_seam(rng: random.Random, seam: str) -> None:
    options = Options(**{seam: SEAMS[seam](rng)})
    assert host_options(options) is options


def test_a_release_build_takes_what_a_host_may_set(release_build: None, rng: random.Random) -> None:
    del release_build
    assert host_options(None) == Options()
    plain = Options(lock_owner="mcp", backoff_rng=random.Random(rng.getrandbits(63)))  # noqa: S311
    assert host_options(plain) is plain


@pytest.mark.parametrize("seam", sorted(SEAMS))
async def test_a_release_build_refuses_each_seam_on_the_mcp_host(
    release_build: None, rng: random.Random, tmp_path: Path, seam: str
) -> None:
    del release_build
    config, options = _config(tmp_path), Options(**{seam: SEAMS[seam](rng)})
    source = ConfigSource({}, tmp_path / "config.toml", root_owned=False, environ={})
    refused = f"Options.{seam}: for tests only: they need the test-hooks build"
    with pytest.raises(ValueError, match=refused):
        host_options(options)
    with pytest.raises(ValueError, match=refused):
        McpServer(config, source, options=options)
    with pytest.raises(ValueError, match=refused):
        await HostBackend.start(config, source, FakeClock(), options=options)
    # Refused before anything was opened.
    assert not config.data_dir.exists()


def test_the_refusal_names_every_seam_set(release_build: None, rng: random.Random) -> None:
    del release_build
    options = Options(testing=SEAMS["testing"](rng), owner_fetcher=object())
    with pytest.raises(ValueError, match=r"^Options\.owner_fetcher, Options\.testing: "):
        host_options(options)
