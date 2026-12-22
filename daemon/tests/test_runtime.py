"""The runtime's boundary (ADR-005): Runtime, AdapterRegistry, token digests.

No relay here: the relay link points at a closed loopback port and backs
off on the fake clock. Scenarios against the real relay are in the harness.
"""

from __future__ import annotations

import asyncio
import json
import random
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from typing import cast

import pytest

import agentconnect.runtime
import agentconnect_core as ac
from agentconnect.adapter import RecordingAdapter
from agentconnect.apiclient import ApiClient
from agentconnect.clock import FakeClock
from agentconnect.config import Config, load_config
from agentconnect.identity import Seeded
from agentconnect.keystore import DataDirLock, FileKeystore
from agentconnect.relay import RelayError
from agentconnect.runtime import AdapterRegistry, ApiError, Runtime, error_reply
from agentconnect.runtime import engine as engine_module
from agentconnect.runtime.engine import DaemonError
from agentconnect.sockets import MAX_SOCKET_PATH, bind_path
from agentconnect.tokens import HUMAN_TOKEN_FILE, TokenDigest


def test_errors_map_to_one_answer_in_every_host() -> None:
    assert error_reply(ApiError(403, "human_only", "no")) == (403, "human_only", "no")
    assert error_reply(DaemonError("not_found", "gone")) == (404, "not_found", "gone")
    assert error_reply(DaemonError("something_new", "x")) == (409, "something_new", "x")
    # A relay's refusal is never read as one of the runtime's own.
    for code, shown in (("rate_limited", "rate_limited"), ("human_only", "other")):
        assert error_reply(RelayError(code, "slow")) == (
            502,
            "relay",
            f"the relay refused the request ({shown})",
        )
    assert error_reply(RelayError("relay_unreachable")) == (
        502,
        "relay_unreachable",
        "the relay can't be reached",
    )
    assert error_reply(RelayError("bad_response")) == (
        502,
        "relay",
        "the relay's answer can't be read",
    )
    assert error_reply(ValueError("a bug")) is None


async def test_agent_sends_are_the_agents(
    runtime_api: ModuleType, tmp_path: Path, rng: random.Random, fake_clock: FakeClock
) -> None:
    async with runtime(runtime_api, tmp_path, rng, fake_clock, serve_api=False) as rt:
        gid = (await rt.agent.create_group("Ops", "deploys"))["group_id"]
        sent = await rt.agent.send(gid, text="hello")
        assert sent["status"] == "queued"
        with pytest.raises(runtime_api.ApiError, match="text or body"):
            await rt.agent.send(gid)
        assert (await rt.agent.events(group_id=gid))["events"] == []  # nothing committed yet
        assert (await rt.agent.safety(gid))["group_id"] == gid


async def test_a_create_whose_records_fail_leaves_no_core_group(
    runtime_api: ModuleType,
    tmp_path: Path,
    rng: random.Random,
    fake_clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A group the core created whose daemon records then fail is deleted
    from the core too: no MLS group, epoch secrets and all, is left that no
    record reaches."""
    async with runtime(runtime_api, tmp_path, rng, fake_clock, serve_api=False) as rt:
        engine = rt._engine
        real = engine.client
        made: list[bytes] = []

        class Client:
            def __getattr__(self, name: str) -> object:
                return getattr(real, name)

            def create_group(self, name: str, purpose: str, policy: bytes | None = None) -> bytes:
                gid = real.create_group(name, purpose, policy)
                made.append(gid)
                return gid

        monkeypatch.setattr(engine, "client", Client())

        def fails(*_args: object) -> None:
            raise RuntimeError("injected")

        monkeypatch.setattr(engine.store, "set_display_name", fails)
        with pytest.raises(RuntimeError, match="injected"):
            engine.create_group("g", "")
        [gid] = made
        with pytest.raises((ac.AgentConnectError, ac.CoreError)):
            real.policy(gid)
        assert engine.store.groups() == []


async def test_an_ignored_frame_is_logged_without_the_relays_text(
    tmp_path: Path, rng: random.Random, fake_clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    told: list[tuple[str, dict[str, object]]] = []

    class Log:
        def info(self, event: str, **fields: object) -> None:
            told.append((event, fields))

    async with runtime(agentconnect.runtime, tmp_path, rng, fake_clock, serve_api=False) as rt:
        monkeypatch.setattr(engine_module, "LOG", Log())
        for frame in (
            {"t": "error", "code": "rate_limited"},
            {"t": "error", "code": "marzipan\x1b[2J"},
            {"t": "error", "code": "relay_unreachable"},
            {"t": "marzipan\x1b[2J"},
            {"t": ["marzipan"]},
        ):
            await rt._engine._dispatch_frame(frame)
        monkeypatch.undo()
    assert told == [
        ("relay_frame_ignored", {"t": t, "code": code})
        for t, code in (
            ("error", "rate_limited"),
            ("error", "other"),
            ("error", "other"),
            ("other", ""),
            ("other", ""),
        )
    ]


def config(tmp_path: Path) -> Config:
    return Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=tmp_path / "data",
        keystore="file",
        api_socket=tmp_path / "s.sock",
    )


def runtime(  # noqa: PLR0913
    api: ModuleType,
    tmp_path: Path,
    rng: random.Random,
    clock: FakeClock,
    *,
    serve_api: bool = True,
    relay_url: str | None = None,
) -> Runtime:
    """A runtime of the runtime under test (``runtime_api``)."""
    cfg = config(tmp_path)
    return cast(
        "Runtime",
        api.Runtime(
            cfg if relay_url is None else replace(cfg, relay_url=relay_url),
            clock=clock,
            keystore=FileKeystore(tmp_path / "data" / "keys"),
            options=api.Options(testing=Seeded(rng.getrandbits(63))),
            serve_api=serve_api,
        ),
    )


def test_the_registry_holds_adapters_by_name_and_closes_at_start() -> None:
    a, b = RecordingAdapter("a"), RecordingAdapter("b")
    reg = AdapterRegistry([a])
    reg.register(b)
    with pytest.raises(ValueError, match="already registered"):
        reg.register(RecordingAdapter("a"))
    assert reg.get("b") is b
    assert reg.first() is a  # a group none of whose adapters is here delivers to it
    assert list(reg) == ["a", "b"]
    assert len(reg) == 2
    assert reg["a"] is a
    reg.close()
    with pytest.raises(RuntimeError, match="before the runtime starts"):
        reg.register(RecordingAdapter("c"))
    assert AdapterRegistry().first() is None


def test_a_token_digest_matches_without_keeping_the_token(tmp_path: Path) -> None:
    path = tmp_path / HUMAN_TOKEN_FILE
    digest = TokenDigest.of_file(path)
    token = path.read_text(encoding="ascii")
    assert digest.matches(token)
    assert not digest.matches(token + "x")
    assert token not in repr(digest)
    assert not hasattr(digest, "__dict__")  # nothing but the hash in it


def test_the_embedded_config_reads_no_file_unless_asked(tmp_path: Path) -> None:
    cfg = tmp_path / "config.toml"
    cfg.write_text('[daemon]\ndisplay_name = "from-file"\n', encoding="utf-8")
    env = {"AC_CONFIG": str(cfg), "HOME": str(tmp_path)}
    assert load_config(None, env).display_name == "from-file"
    assert load_config(None, env, use_file=False).display_name == "agent"


async def test_the_status_shows_the_relay_by_its_origin(
    runtime_api: ModuleType, tmp_path: Path, rng: random.Random, fake_clock: FakeClock
) -> None:
    """The status shows the relay as its scheme and host only: a password or a
    token in the configured URL reaches neither the human nor the agent."""
    secret = rng.randbytes(6).hex()
    cases = (
        (f"ws://agent:pw-{secret}@127.0.0.1:1/v0?token=tok-{secret}", "<redacted>"),
        (f"ws://127.0.0.1:1/v0?token=tok-{secret}", "ws://127.0.0.1:1"),
    )
    for n, (url, shown) in enumerate(cases):
        made = runtime(
            runtime_api, tmp_path / str(n), rng, fake_clock, serve_api=False, relay_url=url
        )
        async with made as rt:
            for status in (rt.status(), await rt.agent.status()):
                assert status["relay"]["url"] == shown
                assert secret not in json.dumps(status)


async def test_a_runtime_starts_once_and_stops_idempotently(
    runtime_api: ModuleType, tmp_path: Path, rng: random.Random, fake_clock: FakeClock
) -> None:
    rt = runtime(runtime_api, tmp_path, rng, fake_clock)
    assert rt.api_address is None  # not served yet
    async with rt:
        assert rt.running
        assert rt.api_address == bind_path(tmp_path / "s.sock")
        assert rt.status()["relay"]["connected"] is False
        with pytest.raises(RuntimeError, match="starts once"):
            await rt.start()
    assert not rt.running
    await rt.stop()
    DataDirLock(tmp_path / "data").release()  # released
    assert not bind_path(tmp_path / "s.sock").exists()


async def test_a_runtime_without_the_api_and_one_that_never_started(
    runtime_api: ModuleType, tmp_path: Path, rng: random.Random, fake_clock: FakeClock
) -> None:
    rt = runtime(runtime_api, tmp_path, rng, fake_clock, serve_api=False)
    await rt.stop()  # never started: just releases
    DataDirLock(tmp_path / "data").release()
    rt = runtime(runtime_api, tmp_path, rng, fake_clock, serve_api=False)
    await rt.start()
    assert rt.api_address is None
    await rt.stop(flush=1.0)  # disconnected: the flush returns at once
    DataDirLock(tmp_path / "data").release()


async def test_a_bad_token_file_releases_the_lock(
    runtime_api: ModuleType, tmp_path: Path, rng: random.Random, fake_clock: FakeClock
) -> None:
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    (data / HUMAN_TOKEN_FILE).write_text("loose")
    (data / HUMAN_TOKEN_FILE).chmod(0o644)
    with pytest.raises(PermissionError, match="mode 0600"):
        runtime(runtime_api, tmp_path, rng, fake_clock)
    DataDirLock(data).release()  # nothing holds it


async def test_a_cancelled_stop_still_releases(
    runtime_api: ModuleType, tmp_path: Path, rng: random.Random, fake_clock: FakeClock
) -> None:
    rt = runtime(runtime_api, tmp_path, rng, fake_clock)
    await rt.start()
    stopping = asyncio.ensure_future(rt.stop())
    await asyncio.sleep(0)  # one turn: the stop starts
    stopping.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stopping
    assert not rt.running
    DataDirLock(tmp_path / "data").release()


async def test_a_socket_path_over_the_platform_limit_binds_a_short_one(
    runtime_api: ModuleType, tmp_path: Path, rng: random.Random, fake_clock: FakeClock
) -> None:
    deep = tmp_path / ("d" * 70) / ("e" * 50)
    cfg = config(tmp_path).with_overrides(data_dir=deep, api_socket=None)
    assert len(str(cfg.socket_path)) > MAX_SOCKET_PATH
    rt = runtime_api.Runtime(
        cfg,
        clock=fake_clock,
        keystore=FileKeystore(deep / "keys"),
        options=runtime_api.Options(testing=Seeded(rng.getrandbits(63))),
    )
    async with rt:
        bound = Path(str(rt.api_address))
        assert bound == bind_path(cfg.socket_path)
        assert len(str(bound)) <= MAX_SOCKET_PATH
        info = await asyncio.to_thread(ApiClient(cfg).request, "GET", "/v0/status")
        assert info["identity"] == rt.status()["identity"]
    assert not await asyncio.to_thread(bound.exists)
