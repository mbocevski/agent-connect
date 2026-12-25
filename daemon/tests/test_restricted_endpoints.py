"""The restricted tier's endpoints (ADR-007 Decision 6): a tier group's
content goes to a restricted endpoint and nowhere else, and no other group's
content ever goes there."""

from __future__ import annotations

import os
import pwd
import random
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions
from agentconnect.a2a_adapter.adapter import TaskRef
from agentconnect.adapters import build_adapters
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigError, load_config
from agentconnect.isolation import restricted_receiver_uids
from agentconnect.webhook import RESTRICTED_SECRET_FILE, WebhookAdapter
from agentconnect_harness.node_store import node_store


def _config(tmp_path: Path, **over: object) -> Config:
    return Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=tmp_path / "data",
        keystore="file",
    ).with_overrides(**over)


def test_the_restricted_webhook_needs_the_tiers_users(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text('[webhook]\nrestricted_callback_socket = "/run/tier/hook.sock"\n')
    with pytest.raises(ConfigError, match="restricted_callback_socket"):
        load_config(path, environ={}, data_dir=tmp_path / "d", relay_url="ws://127.0.0.1:1")


async def test_a_restricted_webhook_is_its_own_adapter(tmp_path: Path) -> None:
    cfg = _config(tmp_path, webhook_restricted_socket=tmp_path / "hook.sock")
    (tmp_path / "data").mkdir(mode=0o700)
    built = build_adapters(cfg, FakeClock())
    restricted = [a for a in built if getattr(a, "restricted", False)]
    assert [a.name for a in restricted] == ["restricted-webhook"]
    assert isinstance(restricted[0], WebhookAdapter)
    secret = tmp_path / "data" / RESTRICTED_SECRET_FILE
    await restricted[0].on_outbound(AsyncMock())
    assert secret.stat().st_mode & 0o777 == 0o600


def test_the_restricted_receiver_is_served_by_the_tiers_users(tmp_path: Path) -> None:
    me = pwd.getpwuid(os.geteuid()).pw_name
    cfg = _config(tmp_path, isolation=True, isolation_restricted_users=(me,))
    assert restricted_receiver_uids(cfg) == frozenset({os.geteuid()})
    assert restricted_receiver_uids(_config(tmp_path)) == frozenset({os.geteuid()})


def test_the_restricted_a2a_agent_needs_the_tiers_users(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text('[a2a]\nrestricted_agent_socket = "/run/tier/a2a.sock"\n')
    with pytest.raises(ConfigError, match="restricted_agent_socket"):
        load_config(path, environ={}, data_dir=tmp_path / "d", relay_url="ws://127.0.0.1:1")


def test_a_restricted_a2a_agent_is_its_own_adapter(tmp_path: Path) -> None:
    """On its socket, served by a restricted user; no facade and none of the
    main agent's settings."""
    cfg = _config(
        tmp_path,
        a2a_restricted_socket=tmp_path / "a2a.sock",
        a2a_local_agent_url="http://127.0.0.1:9",
        a2a_facade_port=1,
    )
    built = [a for a in build_adapters(cfg, FakeClock()) if getattr(a, "restricted", False)]
    assert [a.name for a in built] == ["restricted-a2a"]
    tier = built[0]
    assert isinstance(tier, A2AAdapter)
    assert tier.options.local_agent_socket == tmp_path / "a2a.sock"
    assert tier.options.receiver_uids == restricted_receiver_uids(cfg)
    assert tier.options.facade_port is None
    assert tier.options.facade_socket is None
    assert tier.options.local_agent_token is None
    assert tier.capabilities().answers


async def test_the_restricted_a2a_agents_tasks_are_apart(
    tmp_path: Path, rng: random.Random
) -> None:
    """A task id the restricted agent picks can't replace the main agent's
    task of that id, nor find it."""
    async with node_store(tmp_path / "data", rng.getrandbits(63)) as store:
        main = A2AAdapter(A2AOptions())
        tier = A2AAdapter(A2AOptions(), name="restricted-a2a", restricted=True)
        for a in (main, tier):
            a.bind_node_store(store)
        main._keep_task("t1", TaskRef("own", "ac:v0:a", "i", "m1"))
        tier._keep_task("t1", TaskRef("tier", "ac:v0:b", "i", "m2"))
        main._tasks.clear()
        tier._tasks.clear()
        assert main._task("t1") == TaskRef("own", "ac:v0:a", "i", "m1")
        assert tier._task("t1") == TaskRef("tier", "ac:v0:b", "i", "m2")
        assert tier._task("t2") is None
        # The namespace is in-band: a task id with a NUL is refused by both,
        # so the main agent can't name the restricted agent's key.
        forged = "restricted\0t1"
        main._keep_task(forged, TaskRef("own", "ac:v0:a", "i", "m3"))
        tier._keep_task("x\0y", TaskRef("tier", "ac:v0:b", "i", "m4"))
        main._tasks.clear()
        tier._tasks.clear()
        assert tier._task("t1") == TaskRef("tier", "ac:v0:b", "i", "m2")
        assert main._task(forged) is None
        assert tier._task("x\0y") is None


def test_every_adapter_the_daemon_builds_states_its_audience(tmp_path: Path) -> None:
    """Each kind of adapter says whether it is a restricted endpoint: a new
    kind fails here until it does. Exactly the two restricted ones are; the
    node's own queue and streams aren't built here."""
    cfg = _config(
        tmp_path,
        adapters=("webhook", "sse", "mcp", "a2a"),
        webhook_socket=tmp_path / "hook.sock",
        webhook_restricted_socket=tmp_path / "tier-hook.sock",
        a2a_local_agent_url="http://127.0.0.1:9",
        a2a_restricted_socket=tmp_path / "tier-a2a.sock",
        isolation_restricted_users=("tier",),
    )
    built = build_adapters(cfg, FakeClock())
    for adapter in built:
        assert "restricted" in vars(type(adapter)), type(adapter).__name__
    restricted = {a.name for a in built if getattr(a, "restricted", False)}
    assert restricted == {"restricted-webhook", "restricted-a2a"}
    assert {a.name for a in built} - restricted == {"webhook", "a2a"}
