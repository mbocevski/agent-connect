"""The runtime over the Rust node (agentconnect.runtime.node), without a
relay: what it adds to the node, and that it answers as the Python runtime
does. The contract tests (contract.toml) run on both runtimes too."""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import random
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

import agentconnect.runtime as python
import agentconnect_core as ac
from agentconnect.adapter import Adapter, RecordingAdapter
from agentconnect.adapters import build_adapters
from agentconnect.apiclient import ApiClient
from agentconnect.clock import FakeClock, SystemClock
from agentconnect.config import ADAPTER_NAMES, Config, ConfigError
from agentconnect.identity import Seeded
from agentconnect.keystore import DataDirLock, FileKeystore
from agentconnect.runtime import DataDirLockedError, DeliveryQueue, IsolationError, Options
from agentconnect.runtime.node import AgentApi, ApiError, Runtime
from agentconnect.runtime.runtime import Runtime as PythonRuntime
from agentconnect.sse import SseAdapter
from agentconnect.store import SchemaTooNewError
from agentconnect.tokens import HUMAN_TOKEN_FILE


@pytest.fixture
def config(tmp_path: Path, sockdir: Path) -> Config:
    return Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=tmp_path / "data",
        keystore="file",
        api_socket=sockdir / "s.sock",
    )


@pytest.fixture
def options(rng: random.Random) -> Options:
    return Options(testing=Seeded(rng.getrandbits(63)))


def made(config: Config, options: Options, *adapters: Adapter) -> Runtime:
    return Runtime(config, adapters=adapters, clock=FakeClock(), options=options)


def test_the_agent_api_is_the_python_runtimes() -> None:
    """Same methods and parameters, but one: ``leave(human=True)`` is the
    human's route, and this API holds the agent token only."""

    def surface(api: type) -> dict[str, list[str]]:
        return {
            n: list(inspect.signature(f).parameters)
            for n, f in inspect.getmembers(api, inspect.isfunction)
            if not n.startswith("_")
        }

    want = surface(python.AgentApi)
    want["leave"].remove("human")
    assert surface(AgentApi) == want


async def test_it_answers_as_the_python_runtime_does(
    tmp_path: Path, sockdir: Path, config: Config, options: Options
) -> None:
    async def answers(rt: Any) -> dict[str, Any]:
        gid = (await rt.agent.create_group("Ops", "Plan & ship?", require_verified=True))[
            "group_id"
        ]
        sent = await rt.agent.send(gid, text="hello")
        out = {
            "status": rt.status(),
            "groups": await rt.agent.list_groups(),
            "group": await rt.agent.group_info(gid),
            "sent": sent,
            "safety": await rt.agent.safety(gid),
            "policy": await rt.agent.set_policy(gid, require_verified=True),
            "approvals": await rt.agent.approvals(),
            "listing": await rt.agent.listing_status(),
            "events": await rt.agent.events(0, gid),
        }
        refused = {}
        for name, call in {
            "relax": lambda: rt.agent.set_policy(gid, require_verified=False),
            "unknown group": lambda: rt.agent.group_info("nope"),
            "not an id": lambda: rt.agent.group_info("a/b?c"),
            "human's kind": lambda: rt.agent.send(gid, text="x", kind="control.resume"),
            "no moderator": lambda: rt.agent.grant_floor(gid, None),
        }.items():
            with pytest.raises(Exception) as e:  # noqa: PT011 (compared below)
                await call()
            reply = python.error_reply(e.value)
            assert reply is not None, name
            refused[name] = reply[:2]
        return {"shapes": shape(out), "refused": refused}

    old = config.with_overrides(data_dir=tmp_path / "old", api_socket=sockdir / "o.sock")
    async with python.Runtime(old, clock=FakeClock(), options=options) as rt:
        want = await answers(rt)
    async with made(config, options) as rt:
        assert await answers(rt) == want


async def test_the_agent_is_answered_while_the_hosts_threads_are_all_busy(
    config: Config, options: Options
) -> None:
    """Handlers run blocking work with ``asyncio.to_thread``, as docs/sdk.md
    tells them to: what the agent sends must not wait for it."""
    free = threading.Event()
    async with made(config, options) as rt:
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        busy = loop.run_in_executor(None, free.wait)  # what `to_thread` uses
        try:
            answer = await asyncio.wait_for(rt.agent.list_groups(), 10)
        finally:
            free.set()
            await busy
    assert answer == {"groups": []}


async def test_calls_that_wait_dont_hold_up_the_others(
    config: Config, options: Options, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A call to a relay that never answers keeps its thread for half a
    minute. Python's own number of threads goes by the CPUs: five on one."""
    monkeypatch.setattr("os.process_cpu_count", lambda: 1, raising=False)
    monkeypatch.setattr("os.cpu_count", lambda: 1)
    free = threading.Event()
    async with made(config, options) as rt:
        call = rt.agent._call

        def slow(_api: AgentApi, method: str, path: str, body: Any = None) -> Any:
            return free.wait() if path == "/slow" else call(method, path, body)

        monkeypatch.setattr(AgentApi, "_call", slow)
        waiting = [asyncio.ensure_future(rt.agent._request("GET", "/slow")) for _ in range(40)]
        await asyncio.sleep(0)
        try:
            assert await asyncio.wait_for(rt.agent.list_groups(), 10) == {"groups": []}
        finally:
            free.set()
            await asyncio.gather(*waiting)


async def test_a_stopped_runtime_keeps_no_thread_of_its_calls(
    config: Config, options: Options
) -> None:
    """A host may start and stop many. A call made after the stop is refused
    by the node, as one during it."""
    async with made(config, options) as rt:
        await asyncio.gather(*(rt.agent.list_groups() for _ in range(10)))
        threads = list(rt._calls._threads)
        assert threads
    await asyncio.to_thread(lambda: [t.join(10) for t in threads])
    assert not any(t.is_alive() for t in threads)
    with pytest.raises(RuntimeError, match=r"^the node is stopped$"):
        await rt.agent.list_groups()


#: A host whose agent tries a refused call again at once, and that then stops.
TRIES_AGAIN = """
import asyncio, sys
from pathlib import Path
from agentconnect.config import Config
from agentconnect.runtime.node import Runtime

async def main(data):
    relay = {"relay_url": "ws://127.0.0.1:1", "relay_host": "127.0.0.1:1"}
    rt = Runtime(Config(**relay, data_dir=data, keystore="file"), serve_api=False)
    refused = asyncio.Event()

    async def agent():
        while True:
            try:
                await rt.agent.list_groups()
            except RuntimeError:
                refused.set()

    await rt.start()
    tries = asyncio.ensure_future(agent())
    await asyncio.sleep(0)
    await rt.stop()
    await refused.wait()
    tries.cancel()
    print("stopped", flush=True)

asyncio.run(main(Path(sys.argv[1])))
"""


def test_an_agent_that_tries_a_refused_call_again_leaves_its_host_the_loop(tmp_path: Path) -> None:
    # In a process of its own: a loop that is never free can't end its test.
    done = subprocess.run(
        [sys.executable, "-c", TRIES_AGAIN, str(tmp_path / "data")],
        text=True,
        capture_output=True,
        timeout=8,
        check=False,
    )
    assert (done.returncode, done.stdout) == (0, "stopped\n"), done.stderr


@pytest.mark.parametrize("name", ["flush", "grace"])
@pytest.mark.parametrize("secs", [math.inf, math.nan])
async def test_a_stop_with_no_length_of_time_changes_nothing(
    config: Config, options: Options, name: str, secs: float
) -> None:
    rt = made(config, options)
    await rt.start()
    with pytest.raises(ValueError, match=f"^{name} must be a number of seconds$"):
        await rt.stop(**{name: secs})
    assert rt.running
    assert await rt.agent.list_groups() == {"groups": []}
    await rt.stop()
    assert not rt.running
    DataDirLock(config.data_dir).release()


async def test_a_stop_with_a_negative_time_waits_for_nothing(
    config: Config, options: Options
) -> None:
    rt = made(config, options)
    await rt.start()
    await rt.stop(flush=-1, grace=-1)
    assert not rt.running


def test_a_loop_that_ends_stops_the_runtime_left_open_on_it(
    config: Config, options: Options
) -> None:
    """A host that ends without a stop, with a call still waiting: Python's
    exit waits for the call's thread, so the runtime has to stop before."""

    async def host() -> tuple[Runtime, asyncio.Future[Any]]:
        rt = made(config.with_overrides(default_adapter="mcp"), options)
        await rt.start()
        poll = rt.agent._request("GET", "/v0/deliveries?timeout=60")
        waiting = asyncio.ensure_future(poll)
        await asyncio.sleep(0)
        return rt, waiting

    rt, waiting = asyncio.run(host())
    assert waiting.cancelled()
    rt._calls.shutdown()  # what the exit waits for
    assert not rt.running
    DataDirLock(config.data_dir).release()  # and it let go of the directory


def shape(value: Any) -> Any:
    """The keys and the types of an answer: the values are each runtime's."""
    if isinstance(value, dict):
        return {k: shape(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [shape(v) for v in value]
    return type(value).__name__


async def test_the_separate_user_setup_is_checked_before_anything_is_written(
    config: Config, options: Options
) -> None:
    loose = config.with_overrides(isolation=True, isolation_agent_users=("no-such-user-ac",))
    with pytest.raises(IsolationError, match="no-such-user-ac"):
        made(loose, options)
    assert not config.data_dir.exists()


async def test_a_database_newer_than_the_runtime_is_refused(
    config: Config, options: Options
) -> None:
    async with made(config, options):
        pass
    data = config.data_dir
    made_by_newer = data / "daemon.sqlite3"
    db = ac.Database(str(made_by_newer), (data / "keys" / "db_key").read_bytes())
    ((known,),) = db.query("PRAGMA user_version", [])
    db.execute_script(f"PRAGMA user_version = {known + 1};")
    db.close()
    with pytest.raises(SchemaTooNewError, match=f"schema {known + 1}") as e:
        made(config, options)
    assert (e.value.found, e.value.known) == (known + 1, known)


async def test_a_held_directory_names_its_holder(config: Config, options: Options) -> None:
    held = DataDirLock(config.data_dir, "daemon")
    try:
        with pytest.raises(DataDirLockedError, match=r"a daemon, pid \d+") as e:
            made(config, options)
        assert e.value.holder == "daemon"
    finally:
        held.release()
    async with made(config, options) as rt:
        me = rt.status()["identity"]
        with pytest.raises(DataDirLockedError):
            made(config, options)
    async with made(config, options) as rt:
        assert rt.status()["identity"] == me


def test_a_lock_file_that_cannot_be_used_is_not_called_held(
    config: Config, options: Options
) -> None:
    config.data_dir.mkdir(mode=0o700)
    (config.data_dir / "other").touch(mode=0o600)
    (config.data_dir / "daemon.lock").hardlink_to(config.data_dir / "other")
    with pytest.raises(OSError, match="more than one link"):
        made(config, options)


async def test_the_tcp_port_and_a_hosts_own_adapter_name_reach_the_node(
    config: Config, options: Options, unused_tcp_port: int
) -> None:
    """What a host sets on its Config the node reads; a default adapter that
    is an in-process host's own, which no config file can name, is no error."""
    own = config.with_overrides(api_tcp_port=unused_tcp_port, default_adapter="sdk")
    async with made(own, options, RecordingAdapter("sdk")) as rt:
        assert rt.api_address == f"https://127.0.0.1:{unused_tcp_port}"
        assert rt.config is own


@pytest.mark.parametrize(
    ("listed", "runs"),
    [
        ({}, {"a2a"}),
        ({"default_adapter": "sse"}, {"sse", "a2a"}),
        ({"default_adapter": "mcp"}, {"mcp", "a2a"}),
        ({"adapters": ("webhook", "mcp")}, {"webhook", "mcp", "a2a"}),
        ({"adapters": ("a2a", "sse", "webhook", "mcp")}, {"webhook", "sse", "mcp", "a2a"}),
    ],
    ids=["none", "sse", "mcp", "two", "all"],
)
async def test_the_daemon_runs_the_adapters_its_config_lists(
    config: Config, options: Options, listed: dict[str, Any], runs: set[str]
) -> None:
    """The node's own from the list alone, next to the Python ones
    ``build_adapters`` makes; a group can be pinned to these and no other.
    The A2A adapter runs when it is set up, listed or not."""
    config = config.with_overrides(
        webhook_url="http://127.0.0.1:1/hook", a2a_local_agent_url="http://127.0.0.1:1/", **listed
    )
    async with made(config, options, *build_adapters(config, FakeClock())) as rt:

        def call(method: str, path: str, token: str, body: Any = None) -> tuple[int, Any]:
            raw = None if body is None else json.dumps(body).encode()
            status, answer = rt._node.call(
                method, path, token=token, restricted_socket=False, body=raw
            )
            return status, json.loads(answer)

        human = (config.data_dir / HUMAN_TOKEN_FILE).read_text(encoding="ascii").strip()
        gid = (await rt.agent.create_group("Ops"))["group_id"]
        delivers_to = (await rt.agent.group_info(gid))["delivers_to"]
        assert delivers_to == (list(config.adapter_names) or ["a2a"])
        pinned = {
            n: call("PUT", f"/v0/groups/{gid}/adapters", human, {"adapters": [n]})[0]
            for n in (*ADAPTER_NAMES, "restricted-sse")
        }
        assert pinned == {n: 200 if n in runs else 400 for n in pinned}
        status, answer = call("GET", "/v0/deliveries", rt.agent._token)
        assert (status == 200) is ("mcp" in runs), answer


@pytest.mark.parametrize(
    ("adapter", "listed"),
    [
        (DeliveryQueue(FakeClock()), "mcp"),
        (SseAdapter(FakeClock()), "sse"),
        (SseAdapter(FakeClock(), restricted=True), "sse"),
    ],
    ids=["queue", "stream", "the tier's stream"],
)
async def test_the_python_runtimes_queue_and_stream_are_refused(
    config: Config, options: Options, adapter: Adapter, listed: str
) -> None:
    """The node would never deliver to one, so it says what to do instead:
    at once, or at the start if it was registered later."""
    config = config.with_overrides(default_adapter=listed)
    refused = f"adapter '{adapter.name}' can't be passed in: .* lists '{listed}'"
    with pytest.raises(ValueError, match=refused):
        made(config, options, adapter)
    assert not config.data_dir.exists()
    rt = made(config, options)
    rt.adapters.register(adapter)
    with pytest.raises(ValueError, match=refused):
        await rt.start()
    DataDirLock(config.data_dir).release()


@pytest.mark.parametrize(
    ("listed", "registered"),
    [
        ({"default_adapter": "own"}, "other own"),
        ({"default_adapter": "none"}, "own other"),
        ({"default_adapter": "webhook"}, "own"),
        ({"adapters": ("sse", "a2a", "webhook", "mcp")}, "webhook own"),
        ({"adapters": ("webhook",)}, "other own"),
        ({"adapters": ("own", "mcp", "webhook")}, "webhook own"),
        ({"adapters": ("gone", "sse", "own")}, "other own"),
        ({"default_adapter": "a2a"}, "own a2a"),
        ({"default_adapter": "webhook", "webhook_url": None}, "own webhook"),
        ({"adapters": ("a2a", "own")}, "own a2a"),
    ],
    ids=[
        "its own",
        "no list",
        "one, not registered",
        "some registered",
        "none registered",
        "its own in a list",
        "its own beside one not registered",
        "its own A2A adapter",
        "its own webhook adapter",
        "its own A2A adapter in a list",
    ],
)
async def test_a_group_delivers_where_the_python_runtime_delivers(
    config: Config, options: Options, listed: dict[str, Any], registered: str
) -> None:
    """The adapters the config lists that run: the node's own queue and
    stream, which the Python runtime has to be given, and those the host
    registered. With a list none of which runs, nowhere: its messages are
    held. With no list, the first one the host registered. An A2A or webhook
    adapter the host brings needs nothing in the config."""
    own = config.with_overrides(**{"webhook_url": "http://127.0.0.1:1/hook", **listed})

    def adapters() -> list[Adapter]:
        return [RecordingAdapter(n) for n in registered.split()]

    nodes_own = {"mcp": DeliveryQueue(FakeClock()), "sse": SseAdapter(FakeClock())}
    given = [a for n, a in nodes_own.items() if n in own.adapter_names]

    async def delivers_to(runtime: Any) -> list[str]:
        async with runtime:
            gid = (await runtime.agent.create_group("Ops"))["group_id"]
            return list((await runtime.agent.group_info(gid))["delivers_to"])

    want = await delivers_to(
        PythonRuntime(own, adapters=[*given, *adapters()], clock=FakeClock(), options=options)
    )
    shutil.rmtree(config.data_dir)
    assert await delivers_to(made(own, options, *adapters())) == want


class Keeps(RecordingAdapter):
    """Keeps messages it acknowledged, which the node can't take back."""

    def withdraw(self) -> None: ...


async def test_a_hosts_own_default_adapter_must_be_registered(
    config: Config, options: Options
) -> None:
    rt = made(config.with_overrides(default_adapter="gone"), options, RecordingAdapter("own"))
    with pytest.raises(ValueError, match=r"none of the adapters .* is registered: gone"):
        await rt.start()
    DataDirLock(config.data_dir).release()


async def test_an_adapter_the_node_refuses_registered_later_stops_the_start(
    config: Config, options: Options
) -> None:
    rt = made(config, options)
    rt.adapters.register(Keeps("late"))
    with pytest.raises(ValueError, match="adapter 'late' has withdraw"):
        await rt.start()
    assert not rt.running
    DataDirLock(config.data_dir).release()


def test_what_the_node_cannot_take_is_refused_before_it_opens(
    tmp_path: Path, config: Config, options: Options
) -> None:
    with pytest.raises(ValueError, match="adapter 'rec' has withdraw"):
        made(config, options, Keeps("rec"))
    with pytest.raises(ValueError, match="keystore"):
        Runtime(config, keystore=FileKeystore(tmp_path / "other"), options=options)
    with pytest.raises(ValueError, match="clock"):
        Runtime(config, clock=FakeClock())
    assert not (config.data_dir / "daemon.lock").exists()


def test_a_config_the_node_refuses_is_a_config_error(config: Config) -> None:
    with pytest.raises(ConfigError, match="relay"):
        Runtime(config.with_overrides(relay_url="", relay_host=""), clock=SystemClock())
    DataDirLock(config.data_dir).release()


async def test_the_socket_answers_as_the_api_in_process(config: Config, options: Options) -> None:
    async with made(config, options) as rt:
        gid = (await rt.agent.create_group("Ops"))["group_id"]
        client = ApiClient(rt.config)
        assert await asyncio.to_thread(
            client.request, "GET", f"/v0/groups/{gid}"
        ) == await rt.agent.group_info(gid)
        with pytest.raises(ApiError) as e:
            await rt.agent.leave("nope")
        assert (e.value.status, e.value.code) == (404, "not_found")
