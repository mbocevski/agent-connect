"""An embedded agent whose data directory a daemon already holds (ADR-005
Decision 2, "When the directory is locked: attach"): with
``on_locked="attach"`` it talks to that daemon instead of failing; by
default it fails, and an agent with adapters of its own never attaches."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from agentconnect.identity import Seeded
from agentconnect.runtime import Options
from agentconnect_harness.cluster import Cluster
from agentconnect_harness.headless import Headless, headless
from agentconnect_sdk import AgentConnect, DataDirLockedError, Group, Message
from agentconnect_sdk.embedded import EmbeddedHost

pytestmark = pytest.mark.hosts("daemon")


async def _held(cluster: Cluster, sockdir: Path, tmp_path: Path) -> tuple[Headless, Path]:
    """A daemon holding agent's data directory, with the SSE adapter, and a
    config.toml that names its API socket (as an operator's would)."""
    attached = await headless(cluster, "agent", sockdir, mode="sse")
    config = tmp_path / "config.toml"
    config.write_text(
        f'[relay]\nurl = "{cluster.relay.ws_url}"\n\n[api]\nsocket = "{attached.socket}"\n'
        '[daemon]\nkeystore = "file"\n',
        encoding="utf-8",
    )
    return attached, config


async def test_an_embedded_agent_attaches_to_the_daemon_holding_its_directory(
    cluster: Cluster, sockdir: Path, tmp_path: Path
) -> None:
    peer = await cluster.node("peer")
    held, config = await _held(cluster, sockdir, tmp_path)
    settings = EmbeddedHost.configure(
        None, data_dir=held.node.config.data_dir, relay=None, config=config, display_name=None
    )
    # The harness's clock, as the daemon's: what it stamps, the client reads.
    host = EmbeddedHost(
        settings,
        clock=cluster.clock,
        options=Options(testing=Seeded(cluster.rng.getrandbits(63))),
    )
    ac = AgentConnect.hosted(host, on_locked="attach", config=config)
    seen: list[str] = []

    @ac.on_message
    async def handle(msg: Message, _group: Group) -> None:
        seen.append(msg.raw_text)

    async with ac:
        assert ac.mode == "attach"
        assert (await ac.status())["identity"] == held.node.me
        serving = asyncio.ensure_future(ac.serve())
        try:
            group = await ac.create_group(purpose="attached")
            await cluster.invite(held.node, peer, group.id)
            await peer.send(group.id, {"text": "to the attached agent"})
            await cluster.until_passing(lambda: bool(seen))
            assert seen == ["to the attached agent"]
        finally:
            serving.cancel()
    await held.close()


async def test_by_default_an_embedded_agent_on_a_held_directory_fails(
    cluster: Cluster, sockdir: Path, tmp_path: Path
) -> None:
    held, config = await _held(cluster, sockdir, tmp_path)
    ac = AgentConnect.embedded(data_dir=held.node.config.data_dir, config=config)
    with pytest.raises(DataDirLockedError):
        await ac.start()
    assert ac.mode == "embedded"
    await held.close()


async def test_an_agent_with_adapters_of_its_own_doesnt_attach(
    cluster: Cluster, sockdir: Path, tmp_path: Path
) -> None:
    """An attached client can't run a wrap or extra adapters, so it refuses
    to attach rather than run without them (ADR-005, as for a policy hook)."""
    held, config = await _held(cluster, sockdir, tmp_path)
    settings = EmbeddedHost.configure(
        None, data_dir=held.node.config.data_dir, relay=None, config=config, display_name=None
    )
    host = EmbeddedHost(settings, wrap=lambda adapter: adapter)
    ac = AgentConnect.hosted(host, on_locked="attach")
    with pytest.raises(DataDirLockedError, match="adapters of its own"):
        await ac.start()
    await held.close()


async def test_an_embedded_agent_doesnt_attach_to_another_embedded_agent(
    cluster: Cluster, sockdir: Path, tmp_path: Path
) -> None:
    """Another embedded agent (or an MCP server) delivers to its own
    handlers only, so a second agent attached to it would get nothing: it
    refuses, naming what holds the directory."""
    owner = await cluster.node("agent", host="embedded", serve_api=True, data_dir=sockdir / "agent")
    config = tmp_path / "config.toml"
    config.write_text(
        f'[relay]\nurl = "{owner.config.relay_url}"\n[daemon]\nkeystore = "file"\n',
        encoding="utf-8",
    )
    ac = AgentConnect.embedded(data_dir=owner.config.data_dir, config=config, on_locked="attach")
    with pytest.raises(DataDirLockedError, match="an embedded agent, not a daemon") as e:
        await ac.start()
    assert e.value.holder == "embedded"
    assert ac.mode == "embedded"
