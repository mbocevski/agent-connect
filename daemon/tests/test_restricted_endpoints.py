"""The restricted tier's endpoints (ADR-007 Decision 6): a tier group's
content goes to a restricted endpoint and nowhere else, and no other group's
content ever goes there."""

from __future__ import annotations

import os
import pwd
import random
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions
from agentconnect.a2a_adapter.adapter import TaskRef
from agentconnect.adapter import RecordingAdapter
from agentconnect.adapters import build_adapters
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigError, load_config
from agentconnect.identity import Seeded
from agentconnect.isolation import restricted_receiver_uids
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.runtime.agent import AgentApi
from agentconnect.runtime.engine import RESTRICTED_ENDPOINTS, DaemonError
from agentconnect.store import Store
from agentconnect.webhook import RESTRICTED_SECRET_FILE, WebhookAdapter

NOW = 1_800_000_000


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


def test_a_restricted_webhook_is_its_own_adapter(tmp_path: Path) -> None:
    cfg = _config(tmp_path, webhook_restricted_socket=tmp_path / "hook.sock")
    (tmp_path / "data").mkdir(mode=0o700)
    built = build_adapters(cfg, FakeClock())
    restricted = [a for a in built if getattr(a, "restricted", False)]
    assert [a.name for a in restricted] == ["restricted-webhook"]
    assert isinstance(restricted[0], WebhookAdapter)
    secret = tmp_path / "data" / RESTRICTED_SECRET_FILE
    assert secret.stat().st_mode & 0o777 == 0o600


class Restricted(RecordingAdapter):
    """A recording adapter marked as a restricted endpoint."""

    restricted = True

    def __init__(self) -> None:
        super().__init__()
        self.name = "restricted-recorder"


@pytest.fixture
async def runtime(tmp_path: Path, rng: random.Random) -> AsyncIterator[tuple[Runtime, Restricted]]:
    tier = Restricted()
    ordinary = RecordingAdapter()
    rt = Runtime(
        _config(tmp_path, default_adapter=ordinary.name),
        adapters=[tier, ordinary],
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    yield rt, tier
    await rt.stop(flush=0)


async def test_a_tier_group_goes_to_the_restricted_endpoint_only(
    runtime: tuple[Runtime, Restricted],
) -> None:
    rt, tier = runtime
    engine = rt._engine
    own = engine.create_group("own", "")
    tier_gid = engine.create_group("tier", "")
    engine.store.update_group(tier_gid, tier=True)
    assert engine.adapter_names(tier_gid) == [tier.name]
    assert tier.name not in engine.adapter_names(own)
    # Its events reach the restricted endpoint, never the ordinary one.
    await engine.emit(tier_gid, "member_joined", cause="t/1", identity="ac:v0:x")
    await engine.emit(own, "member_joined", cause="t/2", identity="ac:v0:y")
    ordinary = engine.adapters[engine.adapter_names(own)[0]]
    assert isinstance(ordinary, RecordingAdapter)
    for gid in (tier_gid, own):
        for adapter in (tier, ordinary):
            await engine._notify_group(gid, adapter)  # the events worker's job
    assert {e.group_id for e in tier.events} == {tier_gid}
    assert {e.group_id for e in ordinary.events} == {own}
    assert engine.store.unnotified_groups() == []
    # The restricted agent reads them by its own sequence, from 1; the main
    # agent's sequence has only its own group's.
    restricted = await AgentApi(engine, restricted=True).events(0, None)
    assert [(e["seq"], e["group_id"]) for e in restricted["events"]] == [(1, tier_gid)]
    main = (await rt.agent.events(0, None))["events"]
    assert tier_gid not in {e["group_id"] for e in main}


async def test_without_a_restricted_endpoint_a_tier_group_is_held(
    tmp_path: Path, rng: random.Random
) -> None:
    ordinary = RecordingAdapter()
    rt = Runtime(
        _config(tmp_path, default_adapter="none"),
        adapters=[ordinary],
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    try:
        engine = rt._engine
        tier_gid = engine.create_group("tier", "")
        engine.store.update_group(tier_gid, tier=True)
        # Held for a restricted endpoint, never handed to the first adapter.
        assert engine.adapter_names(tier_gid) == []
        assert engine.adapter_names(engine.create_group("own", "")) == [ordinary.name]
    finally:
        await rt.stop(flush=0)


async def test_a_tier_groups_adapters_cant_be_pinned(runtime: tuple[Runtime, Restricted]) -> None:
    rt, tier = runtime
    engine = rt._engine
    gid = engine.create_group("tier", "")
    engine.store.update_group(gid, tier=True)
    ordinary = next(n for n in engine.adapters if n != tier.name)
    for names in ([ordinary], [tier.name], None):
        with pytest.raises(DaemonError) as e:
            engine.set_adapters(gid, names)
        assert e.value.code == "tier_group"
    assert engine.adapter_names(gid) == [tier.name]


async def test_the_main_agents_card_never_speaks_for_a_tier_group(
    tmp_path: Path, rng: random.Random
) -> None:
    """A tier group's card and capabilities come from its restricted
    endpoints: never the main agent's card."""
    card = {"name": "main"}
    main = RecordingAdapter(card=card)
    rt = Runtime(
        _config(tmp_path, default_adapter=main.name),
        adapters=[Restricted(), main],
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    try:
        engine = rt._engine
        own = engine.create_group("own", "")
        gid = engine.create_group("tier", "")
        engine.store.update_group(gid, tier=True)
        assert engine._own_card(own) == card
        assert engine._own_card(gid) is None
        assert main not in engine.targets(gid)
    finally:
        await rt.stop(flush=0)


def test_the_restricted_receiver_is_served_by_the_tiers_users(tmp_path: Path) -> None:
    me = pwd.getpwuid(os.geteuid()).pw_name
    cfg = _config(tmp_path, isolation=True, isolation_restricted_users=(me,))
    assert restricted_receiver_uids(cfg) == frozenset({os.geteuid()})
    assert restricted_receiver_uids(_config(tmp_path)) == frozenset({os.geteuid()})


async def test_a_tier_group_revealed_after_a_knock_releases_to_the_restricted_agent(
    runtime: tuple[Runtime, Restricted],
) -> None:
    """A tier group starts hidden, as a knock's group does; once revealed, its
    events so far join the restricted agent's sequence, never the main one's."""
    rt, _tier = runtime
    engine = rt._engine
    gid = engine.create_group("tier", "")
    engine.store.update_group(gid, tier=True, hidden=True)
    await engine.emit(gid, "member_joined", cause="t/1", identity="ac:v0:x")
    await engine.emit(gid, "knock_received", cause="t/k", knock_id="k")  # the human's
    with engine.store.tx():
        released = engine.reveal_to_agent(gid)
    assert [e.type for e in released] == ["member_joined"]
    await engine.emit(gid, "member_joined", cause="t/2", identity="ac:v0:y")
    main = (await rt.agent.events(0, None))["events"]
    assert gid not in {e["group_id"] for e in main}
    tier_events = (await AgentApi(engine, restricted=True).events(0, None))["events"]
    assert [(e["seq"], e["type"]) for e in tier_events] == [
        (1, "member_joined"),
        (2, "member_joined"),
    ]


async def test_an_event_for_a_group_with_no_row_is_the_humans_only(
    runtime: tuple[Runtime, Restricted],
) -> None:
    """The check fails closed: a group whose row is gone (deleted, or never
    made) is hidden from the agent and not the restricted tier's, so an event
    raised for it is in neither sequence and is marked notified at once; an
    event with no group at all is still the agent's."""
    rt, _tier = runtime
    engine = rt._engine
    gone = "0" * 32
    assert engine.store.group(gone) is None
    assert engine.hidden_from_agent(gone)
    assert not engine.visible_to_restricted(gone)
    assert not engine.hidden_from_agent(None)
    await engine.emit(gone, "member_joined", cause="t/gone", identity="ac:v0:x")
    await engine.emit(None, "relay_connected", cause="t/none")
    main = (await rt.agent.events(0, None))["events"]
    assert [e["type"] for e in main] == ["relay_connected"]
    assert (await AgentApi(engine, restricted=True).events(0, None))["events"] == []
    assert engine.store.unnotified_groups() == [None]
    assert not any(e["group_id"] == gone for e in engine.store.unnotified_events())


async def test_a_delivery_for_a_group_with_no_row_is_not_held_for_the_agent(
    runtime: tuple[Runtime, Restricted],
) -> None:
    """Hiding the group's events doesn't change what the delivery gate does
    with a group it has no row for: it isn't held in the inbox."""
    rt, _tier = runtime
    assert not rt._engine._gated("0" * 32)


async def test_a_tier_group_without_a_restricted_endpoint_holds_its_events(
    tmp_path: Path, rng: random.Random
) -> None:
    """No restricted endpoint runs: the tier group's events wait for one,
    and the human hears of it, rather than being settled as handed over."""
    ordinary = RecordingAdapter()
    rt = Runtime(
        _config(tmp_path, default_adapter=ordinary.name),
        adapters=[ordinary],
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    try:
        engine = rt._engine
        gid = engine.create_group("tier", "")
        engine.store.update_group(gid, tier=True)
        await engine.emit(gid, "member_joined", cause="t/1", identity="ac:v0:x")
        assert engine.unavailable(gid) == [RESTRICTED_ENDPOINTS]
        engine._start_event_workers({})
        assert gid in engine.store.unnotified_groups()
        assert not ordinary.events
        held = [e.type for e in engine._check_held(gid)]
        assert held == ["adapter_unavailable"]
    finally:
        await rt.stop(flush=0)


async def test_an_ordinary_group_cant_pin_a_restricted_endpoint(
    runtime: tuple[Runtime, Restricted],
) -> None:
    rt, tier = runtime
    engine = rt._engine
    own = engine.create_group("own", "")
    with pytest.raises(DaemonError) as e:
        engine.set_adapters(own, [tier.name])
    assert e.value.code == "bad_request"
    assert tier.name not in engine.adapter_names(own)


def test_the_restricted_stream_comes_with_sse_and_the_tiers_users(tmp_path: Path) -> None:
    def names(**over: object) -> list[tuple[str, bool]]:
        built = build_adapters(_config(tmp_path, adapters=("sse",), **over), FakeClock())
        return [(a.name, getattr(a, "restricted", False)) for a in built]

    assert names() == [("sse", False)]
    assert names(isolation_restricted_users=("tier",)) == [
        ("sse", False),
        ("restricted-sse", True),
    ]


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


async def test_each_adapter_sends_only_in_its_audiences_groups(
    runtime: tuple[Runtime, Restricted],
) -> None:
    rt, tier = runtime
    engine = rt._engine
    own = engine.create_group("own", "")
    gid = engine.create_group("tier", "")
    engine.store.update_group(gid, tier=True)
    ordinary = next(n for n in engine.adapters if n != tier.name)
    body = {"parts": [{"text": "hi"}]}
    as_tier, as_main = engine._outbound_for(tier.name), engine._outbound_for(ordinary)
    for send, group in ((as_tier, own), (as_main, gid)):
        with pytest.raises(DaemonError) as e:
            await send(group, body)
        assert e.value.code == "not_found"
    assert await as_tier(gid, body)
    assert await as_main(own, body)


def test_the_restricted_a2a_agents_tasks_are_apart(tmp_path: Path, rng: random.Random) -> None:
    """A task id the restricted agent picks can't replace the main agent's
    task of that id, nor find it."""
    store = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    try:
        main = A2AAdapter(A2AOptions())
        tier = A2AAdapter(A2AOptions(), name="restricted-a2a", restricted=True)
        for a in (main, tier):
            a.bind_store(store)
            a.bind_clock(FakeClock())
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
    finally:
        store.close()


def test_every_adapter_the_daemon_builds_states_its_audience(tmp_path: Path) -> None:
    """Each kind of adapter says whether it is a restricted endpoint: a new
    kind fails here until it does. Exactly the three restricted ones are."""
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
    assert restricted == {"restricted-webhook", "restricted-sse", "restricted-a2a"}
    assert {a.name for a in built} - restricted == {"webhook", "sse", "mcp", "a2a"}
