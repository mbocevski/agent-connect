"""Embedded mode without a relay: configuration, and what needs a running
runtime or an attached daemon. The embedded runtime against the real relay
is in harness/tests/test_embedded.py and every harness scenario."""

from __future__ import annotations

import asyncio
import math
import random
import secrets
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal, cast, override

import pytest

import agentconnect_core as ac
from agentconnect.identity import Seeded
from agentconnect.keystore import DataDirLock
from agentconnect.runtime import Config, Options
from agentconnect.runtime.node import Runtime
from agentconnect_sdk import (
    AgentConnect,
    AgentConnectError,
    Deduper,
    Group,
    KeystoreError,
    Message,
    SchemaTooNewError,
    SchemaTooOldError,
)
from agentconnect_sdk.dedupe import DEFAULT_CAPACITY
from agentconnect_sdk.embedded import (
    ADAPTER_NAME,
    EmbeddedHost,
    StoredDeduper,
    _Operations,
    default_data_dir,
)
from agentconnect_sdk.models import idempotency_key

RELAY = "wss://relay.example.org"


def configure(  # noqa: PLR0913
    name: str | None = "bot",
    env: dict[str, str] | None = None,
    *,
    data_dir: Path | str | None = None,
    relay: str | None = RELAY,
    config: Path | None = None,
    display_name: str | None = None,
) -> Config:
    return EmbeddedHost.configure(
        name,
        data_dir=data_dir,
        relay=relay,
        config=config,
        display_name=display_name,
        environ=env or {"HOME": "/home/u"},
    )


def test_one_data_directory_per_name() -> None:
    cfg = configure("my-agent")
    assert cfg.data_dir == Path("/home/u/.local/share/agentconnect-my-agent")
    assert cfg.socket_path == cfg.data_dir / "agentconnectd.sock"
    assert cfg.relay_url == RELAY
    assert cfg.default_adapter == ADAPTER_NAME
    assert cfg.display_name == "my-agent"
    xdg = configure("x", {"XDG_DATA_HOME": "/data", "HOME": "/home/u"})
    assert xdg.data_dir == Path("/data/agentconnect-x")


def test_a_name_or_a_data_dir_is_required() -> None:
    with pytest.raises(AgentConnectError, match="name=") as e:
        configure(None)
    assert e.value.code == "bad_config"
    # A trailing newline is the case `$` lets through; the others are control characters.
    for bad in (
        "",
        "../up",
        "-x",
        "a b",
        "x" * 65,
        "bot\n",
        "bot\r\n",
        "bo\tt",
        "bot\x00",
        "\nbot",
    ):
        with pytest.raises(AgentConnectError, match="name"):
            default_data_dir(bad, {"HOME": "/home/u"})


def test_data_dir_and_ac_data_dir_replace_the_default(tmp_path: Path) -> None:
    env = {"HOME": "/home/u", "AC_DATA_DIR": str(tmp_path / "env")}
    assert configure("bot", env, data_dir=tmp_path / "arg").data_dir == tmp_path / "arg"
    assert configure(None, data_dir="~/d").data_dir == Path.home() / "d"
    same = {"HOME": "/home/u", "AC_DATA_DIR": "/home/u/.local/share/agentconnect-bot"}
    assert configure("bot", same).data_dir == Path("/home/u/.local/share/agentconnect-bot")


def test_an_exported_ac_data_dir_never_gives_a_name_another_identity(tmp_path: Path) -> None:
    """The human exported AC_DATA_DIR for one bot's CLI; a second bot started
    from that shell must not take the first one's identity."""
    env = {"HOME": "/home/u", "AC_DATA_DIR": str(tmp_path / "first-bot")}
    with pytest.raises(AgentConnectError, match="AC_DATA_DIR") as e:
        configure("other-bot", env)
    assert e.value.code == "bad_config"


def test_relay_display_name_and_an_explicit_config_file(tmp_path: Path) -> None:
    cfg = configure(relay="wss://relay.example.org:8443", display_name="Bot One")
    assert cfg.relay_url == "wss://relay.example.org:8443"
    assert cfg.relay_host == "relay.example.org:8443"
    assert cfg.display_name == "Bot One"
    toml = tmp_path / "embedded.toml"
    toml.write_text(
        '[daemon]\ndisplay_name = "from-file"\ndefault_adapter = "webhook"\n'
        '[webhook]\ncallback_url = "http://127.0.0.1:9/"\n'
        "[policy]\nsender_per_minute = 5\n",
        encoding="utf-8",
    )
    cfg = configure(config=toml)
    assert cfg.policy_sender_per_minute == 5
    assert cfg.display_name == "from-file"
    assert cfg.default_adapter == ADAPTER_NAME  # deliveries stay in-process
    with pytest.raises(AgentConnectError, match="relay") as e:
        configure(relay="http://not-a-websocket")
    assert e.value.code == "bad_config"


def test_a_refused_relay_is_shown_without_its_password() -> None:
    pw = secrets.token_hex(8)
    with pytest.raises(AgentConnectError, match="got '<redacted>'") as e:
        configure(relay=f"http://u:{pw}@relay.example.org")
    assert pw not in str(e.value)


@pytest.mark.parametrize("login", ["u:{pw}@", "u%3A{pw}%40"])
def test_a_relay_with_a_login_is_refused(login: str) -> None:
    pw = secrets.token_hex(8)
    with pytest.raises(AgentConnectError, match="isn't supported") as e:
        configure(relay=f"wss://{login.replace('{pw}', pw)}relay.example.org")
    assert e.value.code == "bad_config"
    assert pw not in str(e.value)


def test_a_relay_is_required() -> None:
    with pytest.raises(AgentConnectError, match=r"relay\.url is required") as e:
        configure(relay=None)
    assert e.value.code == "bad_config"
    env = {"HOME": "/home/u", "AC_RELAY_URL": RELAY}
    assert configure(relay=None, env=env).relay_url == RELAY


def test_the_daemons_config_file_is_not_read(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".config/agentconnect").mkdir(parents=True)
    (home / ".config/agentconnect/config.toml").write_text(
        '[daemon]\ndisplay_name = "the-daemon"\n', encoding="utf-8"
    )
    assert configure("bot", {"HOME": str(home)}).display_name == "bot"


def test_isolation_is_for_a_separate_daemon_only() -> None:
    cfg = configure().with_overrides(isolation=True)
    with pytest.raises(AgentConnectError, match="separate daemon"):
        EmbeddedHost(cfg)


class _ReleaseNode:
    """``agentconnect_core.Node`` as a release wheel has it: no test hooks."""


def test_a_release_build_refuses_options_that_choose_the_keys(
    monkeypatch: pytest.MonkeyPatch, rng: random.Random, tmp_path: Path
) -> None:
    """The embedded host refuses the seeded keys, a test seam, outside the
    test-hooks build, before anything is opened; what a host may set it takes.
    (Any seam: daemon/tests/test_host_options.py.)"""
    cfg = configure(data_dir=tmp_path / "bot")
    seeded = Options(testing=Seeded(rng.getrandbits(63)))
    EmbeddedHost(cfg, options=seeded)  # the test build takes it
    monkeypatch.setattr(ac, "Node", _ReleaseNode)
    with pytest.raises(ValueError, match="for tests only: they need the test-hooks build"):
        EmbeddedHost(cfg, options=seeded)
    EmbeddedHost(cfg, options=Options(backoff_rng=random.Random(rng.getrandbits(63))))  # noqa: S311
    assert not (tmp_path / "bot").exists()


async def test_a_stop_that_fails_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """To whoever stops the agent: every caller of the one shutdown."""
    config = tmp_path / "c.toml"
    config.write_text(f'[daemon]\nkeystore = "file"\n[relay]\nurl = "{RELAY}"\n')
    ac = AgentConnect.embedded(data_dir=tmp_path / "bot", config=config)
    stop = Runtime.stop

    async def fails(runtime: Runtime, **waits: Any) -> None:
        await stop(runtime, **waits)
        msg = "the disk is gone"
        raise RuntimeError(msg)

    monkeypatch.setattr(Runtime, "stop", fails)
    await ac.start()
    ends = await asyncio.gather(ac.aclose(), ac.aclose(), return_exceptions=True)
    assert [str(e) for e in ends] == ["the disk is gone"] * 2
    await ac.aclose()  # stopped all the same


async def test_a_stop_that_is_overdue_has_a_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client counts as stopped, and starts again once the lock is free."""
    config = tmp_path / "c.toml"
    config.write_text(f'[daemon]\nkeystore = "file"\n[relay]\nurl = "{RELAY}"\n')
    agent = AgentConnect.embedded(data_dir=tmp_path / "bot", config=config)
    stop = Runtime.stop

    async def overdue(runtime: Runtime, **waits: Any) -> None:
        await stop(runtime, **waits)
        msg = "the stop still waits for the workers (outbox)"
        raise ac.StopOverdueError(msg)

    await agent.start()
    with monkeypatch.context() as patched:
        patched.setattr(Runtime, "stop", overdue)
        with pytest.raises(AgentConnectError, match="workers") as raised:
            await agent.aclose()
    assert raised.value.code == "stop_overdue"
    await agent.start()
    await agent.aclose()


@pytest.mark.parametrize("flush", [math.inf, math.nan])
async def test_a_stop_with_no_length_of_time_changes_nothing(tmp_path: Path, flush: float) -> None:
    config = tmp_path / "c.toml"
    config.write_text(f'[daemon]\nkeystore = "file"\n[relay]\nurl = "{RELAY}"\n')
    host = EmbeddedHost(configure(config=config, data_dir=tmp_path / "bot"), serve_api=False)

    async def handled(_: Any) -> Literal["handled"]:
        return "handled"

    await host.start(handled)
    assert host._adapter is not None
    host._adapter.open()  # as while it serves
    with pytest.raises(ValueError, match=r"^flush must be a number of seconds$"):
        await host.stop(flush=flush)
    assert host._adapter.is_open
    await host.stop()
    assert host._runtime is None


async def test_an_unstarted_embedded_client(tmp_path: Path) -> None:
    ac = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", relay=RELAY, dedupe=Deduper())
    assert ac.mode == "embedded"
    assert ac.data_dir == tmp_path / "bot"
    with pytest.raises(AgentConnectError, match="isn't running") as e:
        await ac.status()
    assert e.value.code == "not_running"
    with pytest.raises(AgentConnectError, match="isn't running"):
        await ac.serve()
    with pytest.raises(AgentConnectError, match="mode must be auto"):
        await ac.serve("sse")
    # The webhook and the stream are an attached client's.
    with pytest.raises(AgentConnectError, match="attached") as e:
        ac.webhook_receiver(port=1)
    assert e.value.code == "embedded"
    with pytest.raises(AgentConnectError, match="attached"):
        await ac.stream()
    with pytest.raises(AgentConnectError, match="attached"):
        await ac.receive({}, b"{}")
    await ac.aclose()  # nothing started, nothing to stop
    assert not (tmp_path / "bot").exists()  # nothing was created


class FailingIds:
    """The runtime's handled ids, on a database that fails while ``down``."""

    def __init__(self) -> None:
        self.kept: set[str] = set()
        self.down = False
        self.fails_after_a_handler = True

    def _check(self) -> None:
        if self.down:
            msg = "the database is busy"
            raise RuntimeError(msg)

    def __contains__(self, key: object) -> bool:
        self._check()
        return key in self.kept

    def add(self, key: str) -> None:
        self._check()
        self.kept.add(key)


async def test_a_message_whose_handling_isnt_recorded_is_neither_stuck_nor_run_again(
    tmp_path: Path, make_payload: Callable[..., dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    """The database fails just as the handler finishes: the message counts as
    handled, so it holds up nothing after it and user code gets it once."""
    ids = FailingIds()
    dedupe = StoredDeduper(lambda: ids)
    agent = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", relay=RELAY, dedupe=dedupe)
    seen: list[str] = []

    @agent.on_message
    async def handle(msg: Message, _group: Group) -> None:
        seen.append(msg.msg_id)
        ids.down = ids.fails_after_a_handler

    first = make_payload(msg_id="m1")
    assert await agent.dispatch(first) == "handled"
    assert "the database is busy" not in caplog.text
    assert "handled_not_recorded: RuntimeError" in caplog.text

    # Handed over again: refused while nobody can tell, a duplicate after.
    with pytest.raises(RuntimeError):
        await agent.dispatch(first)
    ids.down = False
    assert await agent.dispatch(first) == "duplicate"
    assert ids.kept == set()
    # The next message is recorded, and what was missed with it, so a restart
    # finds it there too.
    ids.fails_after_a_handler = False
    second = make_payload(msg_id="m2")
    assert await agent.dispatch(second) == "handled"
    assert seen == ["m1", "m2"]
    assert ids.kept == {idempotency_key(first), idempotency_key(second)}


def test_an_id_that_could_never_be_recorded_is_still_not_claimed_again() -> None:
    """Its write fails every time while so many others succeed that memory's
    newest ids no longer hold it."""

    class RefusesOne(FailingIds):
        @override
        def add(self, key: str) -> None:
            if key == "bad":
                raise RuntimeError(key)
            super().add(key)

    ids = RefusesOne()
    dedupe = StoredDeduper(lambda: ids)
    for key in ("bad", *(f"m{n}" for n in range(DEFAULT_CAPACITY + 1))):
        assert dedupe.claim(key)
        dedupe.done(key)
    assert not dedupe.claim("bad")


def test_what_a_failing_database_missed_is_recorded_a_few_at_a_time() -> None:
    """Recording runs on the agent's event loop: one message never writes all
    that a long failure left behind."""
    ids = FailingIds()
    dedupe = StoredDeduper(lambda: ids)
    for n in range(40):
        ids.down = False
        assert dedupe.claim(f"m{n}")
        ids.down = True
        dedupe.done(f"m{n}")
    ids.down = False
    written = []
    for n in range(40, 43):
        assert dedupe.claim(f"m{n}")
        dedupe.done(f"m{n}")
        written.append(len(ids.kept))
    assert written == [17, 34, 43]
    assert ids.kept == {f"m{n}" for n in range(43)}


async def test_a_config_the_node_refuses_is_an_sdk_error(tmp_path: Path) -> None:
    keys = tmp_path / "keys.json"
    keys.write_text("not JSON", encoding="utf-8")
    agent = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", relay=RELAY)
    host = agent._host
    assert host is not None
    host.config = host.config.with_overrides(keystore="file", a2a_card_keys_file=keys)
    with pytest.raises(AgentConnectError, match=r"keys\.json didn't load: it isn't JSON") as e:
        await agent.start()
    assert e.value.code == "bad_config"


@pytest.mark.parametrize("relay", [RELAY, "ws://127.0.0.1:9/"])
async def test_without_ca_certificates_only_a_relay_that_needs_them_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relay: str
) -> None:
    """On a system without root certificates, such as a slim container."""
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "none"))
    agent = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", relay=relay)
    host = agent._host
    assert host is not None
    host.config = host.config.with_overrides(keystore="file")
    if relay.startswith("ws://"):
        async with agent:
            assert await agent.groups() == []
        return
    with pytest.raises(
        AgentConnectError, match="install ca-certificates or set SSL_CERT_FILE"
    ) as e:
        await agent.start()
    assert e.value.code == "bad_config"
    DataDirLock(tmp_path / "bot").release()  # and nothing of it still runs


async def test_a_data_directory_a_newer_version_migrated_is_an_sdk_error(tmp_path: Path) -> None:
    """The node refuses it before writing anything: start() says so as the
    SDK's own error."""
    agent = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", relay=RELAY)
    host = agent._host
    assert host is not None
    host.config = config = host.config.with_overrides(keystore="file")
    await Runtime(config).stop()  # makes the databases; it never connects
    data = config.data_dir
    made_by_newer = data / "daemon.sqlite3"
    db = ac.Database(str(made_by_newer), (data / "keys" / "db_key").read_bytes())
    ((known,),) = db.query("PRAGMA user_version", [])
    db.execute_script(f"PRAGMA user_version = {known + 1};")
    db.close()
    with pytest.raises(SchemaTooNewError) as e:
        await agent.start()
    assert e.value.code == "schema_too_new"
    assert f"schema {known + 1}" in e.value.message
    assert isinstance(e.value, AgentConnectError)
    await agent.aclose()


async def test_a_data_directory_an_older_release_wrote_is_an_sdk_error(tmp_path: Path) -> None:
    agent = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", relay=RELAY)
    host = agent._host
    assert host is not None
    host.config = config = host.config.with_overrides(keystore="file")
    await Runtime(config).stop()  # makes the databases; it never connects
    data = config.data_dir
    db = ac.Database(str(data / "daemon.sqlite3"), (data / "keys" / "db_key").read_bytes())
    db.execute_script("PRAGMA user_version = 2;")
    db.close()
    with pytest.raises(SchemaTooOldError) as e:
        await agent.start()
    assert e.value.code == "schema_too_old"
    assert "identity export" in e.value.message
    assert isinstance(e.value, AgentConnectError)
    await agent.aclose()


async def test_a_keystore_refusal_is_an_sdk_error(tmp_path: Path) -> None:
    agent = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", relay=RELAY)
    host = agent._host
    assert host is not None
    host.config = config = host.config.with_overrides(keystore="file")
    config.data_dir.mkdir(mode=0o700, parents=True)
    record = config.data_dir / "keystore-kind"
    record.write_text("nonsense")
    record.chmod(0o600)
    with pytest.raises(KeystoreError) as e:
        await agent.start()
    assert e.value.code == "keystore"
    assert "keystore record can't be read" in e.value.message
    assert isinstance(e.value, AgentConnectError)
    assert isinstance(e.value, RuntimeError), "what 0.2.0 raised"
    await agent.aclose()


def test_attach_is_the_daemon_client(isolated_env: None, data_dir: Path) -> None:
    ac = AgentConnect.attach(data_dir=data_dir)
    assert ac.mode == "attach"
    assert ac.data_dir == data_dir


# -- a call the stop cuts off --------------------------------------------------------

LOOKUPS: dict[str, tuple[Any, ...]] = {"status": (), "list_groups": (), "group_info": ("g1",)}
#: The operations with side effects: repeating one may do it twice.
EFFECTS: dict[str, tuple[Any, ...]] = {
    "create_group": ("Ops", ""),
    "create_invite": ("g1", 1, 60),
    "send": ("g1", {"body": {}}),
    "leave": ("g1",),
    "accept": ("https://relay.example.org/i/x", None),
}


class Ending:
    """A runtime whose calls all end with ``error``."""

    def __init__(self, error: Exception, *, running: bool) -> None:
        self.error, self.running, self.agent = error, running, self

    def __getattr__(self, _name: str) -> Any:
        async def call(*_args: object, **_kw: object) -> dict[str, Any]:
            raise self.error

        return call


async def ended(op: str, args: tuple[Any, ...], error: Exception, *, running: bool) -> Any:
    host = SimpleNamespace(running=lambda: Ending(error, running=running))
    with pytest.raises(AgentConnectError) as e:
        await getattr(_Operations(cast("Any", host)), op)(*args)
    assert type(e.value) is AgentConnectError
    return e.value


def test_every_operation_is_a_lookup_or_has_effects() -> None:
    """An operation added to the SDK has to be put in one of the two."""
    operations = {name for name in vars(_Operations) if not name.startswith("_")}
    assert not LOOKUPS.keys() & EFFECTS.keys()
    assert operations == LOOKUPS.keys() | EFFECTS.keys()


@pytest.mark.parametrize("running", [True, False])
@pytest.mark.parametrize("op", EFFECTS)
async def test_an_operation_the_stop_cut_off_may_have_happened(op: str, running: bool) -> None:
    """Whether the stop has finished by then or not."""
    error = await ended(op, EFFECTS[op], ac.CallInterruptedError("cut"), running=running)
    assert error.code == "interrupted"
    assert "may or may not have happened" in error.message


@pytest.mark.parametrize("op", LOOKUPS)
async def test_a_lookup_the_stop_cut_off_is_not_running(op: str) -> None:
    error = await ended(op, LOOKUPS[op], ac.CallInterruptedError("cut"), running=False)
    assert error.code == "not_running"


@pytest.mark.parametrize("op", EFFECTS | LOOKUPS)
async def test_an_operation_that_never_started_is_not_running(op: str) -> None:
    error = await ended(op, (EFFECTS | LOOKUPS)[op], RuntimeError("stopped"), running=False)
    assert (error.code, error.message) == ("not_running", "stopped")


async def test_an_invite_cut_off_by_the_agents_own_shutdown(tmp_path: Path) -> None:
    """The relay has the request and never answers; then the agent stops."""
    asked = asyncio.Event()

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while line := await reader.readline():
            if line.startswith(b"POST "):
                asked.set()
        writer.close()

    relay = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = relay.sockets[0].getsockname()[1]
    config = tmp_path / "config.toml"
    config.write_text(
        f'[relay]\nurl = "ws://127.0.0.1:{port}"\nhost = "relay.example.org"\n'
        '[daemon]\nkeystore = "file"\n',
        encoding="utf-8",
    )
    agent = AgentConnect.embedded("bot", data_dir=tmp_path / "bot", config=config)
    await agent.start()
    try:
        group = await agent.create_group("Trip")
        invite = asyncio.ensure_future(group.invite())
        await asyncio.wait_for(asked.wait(), 10)
        assert not invite.done()
    finally:
        await agent.aclose()
        relay.close()
    with pytest.raises(AgentConnectError) as cut:
        await invite
    assert cut.value.code == "interrupted"
    with pytest.raises(AgentConnectError) as late:
        await group.invite()
    assert late.value.code == "not_running"
