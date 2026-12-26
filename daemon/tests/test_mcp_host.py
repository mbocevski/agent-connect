"""The MCP host on the Rust node, without a relay (agentconnect.mcp.backend):
what it opens, serves and lets go of. The scenarios with a relay are in
harness/tests/test_mcp.py."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import random
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast

import httpx
import pytest

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigSource, config_from_tables
from agentconnect.identity import Seeded
from agentconnect.keystore import DataDirAccessError, DataDirLock
from agentconnect.mcp import ToolError
from agentconnect.mcp.backend import AttachBackend, HostBackend, _open_node
from agentconnect.runtime import DataDirLockedError, Options, Runtime
from agentconnect.sockets import local_async_tcp_transport, tcp_base_url


def made(tmp_path: Path, **tables: dict[str, Any]) -> tuple[Config, ConfigSource]:
    """A host's config on a relay nothing answers at, and its source."""
    data = tmp_path / "data"
    source = ConfigSource(
        {
            "relay": {"url": "ws://127.0.0.1:9/", "host": "127.0.0.1:9"},
            "daemon": {"data_dir": str(data), "default_adapter": "mcp", "keystore": "file"},
            **tables,
        },
        path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
    )
    return config_from_tables(source.tables, False, source.path, {}), source


@pytest.fixture
def options(rng: random.Random) -> Options:
    return Options(testing=Seeded(rng.getrandbits(63)))


async def test_an_attached_session_reads_what_the_host_holds(
    tmp_path: Path, options: Options
) -> None:
    config, source = made(tmp_path)
    host = await HostBackend.start(config, source, FakeClock(), options=options)
    attached = AttachBackend(config, "mcp")
    try:
        gid = (await host.create_group("Ops", "Plan & ship?"))["group_id"]
        assert await attached.groups() == await host.groups()
        # The group timer looks at the key in its own time: until then it's null.
        async with asyncio.timeout(5):
            while (await host.group_info(gid))["own_key"] is None:  # noqa: ASYNC110
                await asyncio.sleep(0.001)
        assert await attached.group_info(gid) == await host.group_info(gid)
        assert (await host.group_info(gid))["purpose"] == "Plan & ship?"
        # A query's values reach the route as they are.
        assert (await host.events(0, gid))["events"] == (await attached.events(0, gid))["events"]
        # The listing manager runs, and nothing told the human that rules
        # don't count: the isolation was set before the start.
        assert await host.listing_status() == {"listing": None}
        assert "rules_inert" not in json.dumps(await host.events(0, None))
        for backend in (host, attached):
            with pytest.raises(ToolError) as e:
                await backend.group_info("nope")
            assert (e.value.code, e.value.status) == ("not_found", 404)
            with pytest.raises(ToolError, match="not an id"):
                await backend.group_info("a/b")
            with pytest.raises(ToolError) as e:
                await backend.take("nope", False, 0)
            assert e.value.code == "not_found"
    finally:
        await attached.close()
        await host.close()
    DataDirLock(config.data_dir).release()  # let go


async def test_a_host_that_loses_the_lock_says_who_holds_it(
    tmp_path: Path, options: Options
) -> None:
    config, source = made(tmp_path)
    held = DataDirLock(config.data_dir, "daemon")
    try:
        with pytest.raises(DataDirLockedError) as e:
            await HostBackend.start(config, source, FakeClock(), options=options)
        assert e.value.holder == "daemon"
        assert f"(a daemon, pid {os.getpid()}) is using {config.data_dir}" in str(e.value)
    finally:
        held.release()


async def test_the_lock_names_the_mcp_host(tmp_path: Path, options: Options) -> None:
    config, source = made(tmp_path)
    host = await HostBackend.start(config, source, FakeClock(), options=options)
    try:
        assert DataDirLock.probe(config.data_dir) == (True, "mcp")
    finally:
        await host.close()


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """A directory whose sockets are bound where they are named: pytest's
    paths can be too long for a socket, which is then bound elsewhere."""
    path = Path(tempfile.mkdtemp(prefix="ac-", dir="/tmp"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


async def test_a_start_that_fails_lets_everything_go(
    tmp_path: Path, short_dir: Path, options: Options
) -> None:
    """The API socket's path is a file that isn't a socket: never replaced."""
    taken = short_dir / "taken"
    taken.write_text("mine", encoding="utf-8")
    config, source = made(tmp_path, api={"socket": str(taken)})
    with pytest.raises(OSError, match="is not a socket"):
        await HostBackend.start(config, source, FakeClock(), options=options)
    assert taken.read_text(encoding="utf-8") == "mine"
    DataDirLock(config.data_dir).release()


def _sockets(*under: Path) -> dict[str, int]:
    """Each socket under the directories, and its mode."""
    modes = {str(p): p.lstat().st_mode for d in under for p in d.rglob("*")}
    return {p: stat.S_IMODE(m) for p, m in modes.items() if stat.S_ISSOCK(m)}


async def test_the_host_serves_the_one_socket_the_runtime_serves(
    tmp_path: Path, short_dir: Path, options: Options
) -> None:
    """The same path and mode, no other socket, and gone after the close."""

    config, source = made(tmp_path, api={"socket": str(short_dir / "api.sock")})
    runtime = Runtime(config, clock=FakeClock(), options=options)
    await runtime.start()
    try:
        before, address = _sockets(config.data_dir, short_dir), runtime.api_address
    finally:
        await runtime.stop(flush=0)
    assert before == {str(short_dir / "api.sock"): 0o600}

    config, source = made(tmp_path / "node", api={"socket": str(short_dir / "api.sock")})
    host = await HostBackend.start(config, source, FakeClock(), options=options)
    try:
        assert _sockets(config.data_dir, short_dir) == before
        assert host.node.address == str(address)
    finally:
        await host.close()
    assert _sockets(config.data_dir, short_dir) == {}


async def _tcp_seen(port: int, data: Path) -> dict[str, Any]:
    """What answers on the port: who it lets in, and from where."""

    async def get(authorization: str | None, **headers: str) -> tuple[int, str]:
        if authorization is not None:
            headers["Authorization"] = authorization
        transport = local_async_tcp_transport(port, data)
        async with httpx.AsyncClient(transport=transport, base_url=tcp_base_url(port)) as client:
            answer = await client.get("/v0/approvals/messages/nope", headers=headers)
        return answer.status_code, str(answer.json()["code"])

    tokens = {n: (data / f"{n}-token").read_text().strip() for n in ("human", "api", "restricted")}
    seen: dict[str, Any] = {name: await get(f"Bearer {t}") for name, t in tokens.items()}
    seen["none"] = await get(None)
    seen["other"] = await get("Bearer not-a-token")
    seen["browser"] = await get(f"Bearer {tokens['human']}", Origin="https://x.test")
    seen["another host"] = await get(f"Bearer {tokens['human']}", Host="x.test")
    if sys.platform == "linux":  # all of 127/8 is this machine's there
        with pytest.raises(ConnectionRefusedError):
            await asyncio.open_connection("127.0.0.2", port)
    names = ("api-tls.crt", "api-tls.key", "api-tls.sha256")
    seen["modes"] = {n: stat.S_IMODE((data / n).stat().st_mode) for n in names}
    seen["sockets"] = _sockets(data)
    return seen


async def test_the_host_serves_the_tcp_port_as_the_runtime_does(
    tmp_path: Path, options: Options
) -> None:
    """Loopback only, the same answer to each token and to a browser, no
    socket beside it, and nothing listening after the close."""
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]

    config, source = made(tmp_path, api={"tcp_port": port})
    runtime = Runtime(config, clock=FakeClock(), options=options)
    await runtime.start()
    try:
        before, address = await _tcp_seen(port, config.data_dir), runtime.api_address
    finally:
        await runtime.stop(flush=0)
    assert before["human"][0] == 404
    assert before["api"] == (403, "human_only")
    assert before["none"][0] == before["other"][0] == 401
    assert before["sockets"] == {}

    config, source = made(tmp_path / "node", api={"tcp_port": port})
    host = await HostBackend.start(config, source, FakeClock(), options=options)
    try:
        assert await _tcp_seen(port, config.data_dir) == before
        assert host.node.address == str(address)
    finally:
        await host.close()
    with pytest.raises(ConnectionRefusedError):
        await asyncio.open_connection("127.0.0.1", port)


async def test_a_config_the_node_refuses_is_a_bad_config(tmp_path: Path, options: Options) -> None:
    config, source = made(tmp_path)
    bad = ConfigSource({**source.tables, "api": {"tcp_port": -1}}, source.path, False, {})
    with pytest.raises(ToolError) as e:
        await HostBackend.start(config, bad, FakeClock(), options=options)
    assert e.value.code == "bad_config"


async def test_without_a_seed_the_host_opens_the_production_way(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keys in memory and a seed exist only in the test build's open: a host
    not given a seed never gets there, in that build either."""
    opened: list[dict[str, Any]] = []

    class Opens:
        @staticmethod
        def open(_tables: str, **given: Any) -> None:
            opened.append(given)
            raise ValueError("opened")

        @staticmethod
        def _open_for_testing(*_a: object, **_k: object) -> None:
            raise AssertionError("a test node")

    monkeypatch.setattr(ac, "Node", Opens)
    config, source = made(tmp_path)
    with pytest.raises(ToolError, match="opened"):
        await HostBackend.start(config, source, FakeClock())
    (given,) = opened
    assert set(given) == {"config_path", "root_owned", "environ", "holder"}
    assert given["holder"] == "mcp"


async def test_busy_exits_repeat_cleanly(tmp_path: Path, rng: random.Random) -> None:
    """Closed again and again with a take waiting and calls in flight: each
    close ends them and frees the directory for the next start."""
    config, source = made(tmp_path)
    for _ in range(5):
        options = Options(testing=Seeded(rng.getrandbits(63)))
        host = await HostBackend.start(config, source, FakeClock(), options=options)
        waiting = asyncio.ensure_future(host.take(None, False, 300))
        calls = [asyncio.ensure_future(host.create_group(f"g{i}", "")) for i in range(4)]
        await asyncio.gather(*calls)
        reads = [asyncio.ensure_future(host.groups()) for _ in range(8)]
        await host.close()
        assert (await waiting).items == []
        await asyncio.gather(*reads, return_exceptions=True)
        DataDirLock(config.data_dir).release()
        await host.close()  # closing a closed host does nothing


async def test_a_cancelled_take_leases_nothing(tmp_path: Path, options: Options) -> None:
    config, source = made(tmp_path)
    host = await HostBackend.start(config, source, FakeClock(), options=options)
    try:
        take = asyncio.ensure_future(host.take(None, False, 300))
        await until(lambda: host.queue.waiting == 1)
        take.cancel()
        with pytest.raises(asyncio.CancelledError):
            await take
        # No take is left behind to lease a message nobody reads.
        await until(lambda: host.queue.waiting == 0)
    finally:
        await host.close()


async def until(predicate: Callable[[], bool]) -> None:
    """Poll the node, which has no pulse to wait on (TESTING.md)."""

    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), 5)


def test_another_users_directory_is_the_locks_own_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the session tells apart from a config it can't use."""

    class Refuses:
        @staticmethod
        def open(_tables: str, **_: Any) -> None:
            raise ac.DataDirAccessError("the data directory belongs to another user")

    monkeypatch.setattr(ac, "Node", Refuses)
    config, source = made(tmp_path)
    with pytest.raises(DataDirAccessError, match="belongs to another user"):
        _open_node(config, source, FakeClock(), Options())


class FakeNode:
    """A node whose stop the test lets end."""

    def __init__(self) -> None:
        self.is_open = True
        self.stopping, self.may_stop = asyncio.Event(), asyncio.Event()

    def delivery_queue(self) -> None:
        return None

    async def stop(self) -> None:
        self.stopping.set()
        await self.may_stop.wait()
        self.is_open = False


async def test_a_cancelled_close_still_stops_the_node() -> None:
    node = FakeNode()
    closing = asyncio.ensure_future(HostBackend(cast("Any", node), "token").close())
    await node.stopping.wait()
    closing.cancel()
    await asyncio.sleep(0)
    assert not closing.done()  # the lock isn't let go yet: nor is the caller
    node.may_stop.set()
    with pytest.raises(asyncio.CancelledError):
        await closing
    assert not node.is_open


class SilentRelay:
    """A relay on loopback that takes every connection and never answers."""

    def __init__(self) -> None:
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"ws://127.0.0.1:{self._listener.getsockname()[1]}"
        self.invite_came = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _read(self, conn: socket.socket) -> None:
        heard = b""
        with conn, contextlib.suppress(OSError):
            while data := conn.recv(65536):
                heard += data
                if b"POST /v0/invites" in heard:
                    self.invite_came.set()

    def close(self) -> None:
        self._listener.close()


@pytest.mark.parametrize("cancelled", [False, True], ids=["waiting", "cancelled"])
def test_a_call_the_relay_never_answers_does_not_hold_up_the_exit(
    tmp_path: Path, options: Options, cancelled: bool
) -> None:
    """The process ends promptly, its call's thread included (`asyncio.run`
    waits for it), and the agent is told the call may have happened: the
    relay has its request."""
    relay = SilentRelay()
    config, source = made(tmp_path, relay={"url": relay.url, "host": "relay.test"})

    async def session() -> None:
        host = await HostBackend.start(config, source, FakeClock(), options=options)
        try:
            gid = (await host.create_group("Ops", ""))["group_id"]
            call = asyncio.ensure_future(host.create_invite(gid, 1, 600))
            assert await asyncio.to_thread(relay.invite_came.wait, 5)
            if cancelled:
                call.cancel()
        finally:
            await host.close()
        if cancelled:
            with pytest.raises(asyncio.CancelledError):
                await call
            return
        with pytest.raises(ToolError, match="may or may not have happened") as e:
            await call
        assert e.value.code == "interrupted"
        # One made after the end never ran, and says so.
        with pytest.raises(ToolError, match="nothing was done") as e:
            await host.groups()
        assert e.value.code == "not_running"

    started = time.monotonic()
    try:
        asyncio.run(session())
    finally:
        relay.close()
    assert time.monotonic() - started < 8  # a request waits 30 s for its answer
    DataDirLock(config.data_dir).release()


@pytest.mark.parametrize("relay", ["wss://relay.example.org", "ws://127.0.0.1:9/"])
def test_without_ca_certificates_only_a_relay_that_needs_them_is_refused(
    tmp_path: Path, relay: str
) -> None:
    """The real command on a system without root certificates, such as a slim
    container: one line that says what to do, and exit 2. A plain relay on this
    machine needs none, so there the session starts, as it ends with stdin."""
    config = tmp_path / "config.toml"
    config.write_text('[daemon]\nkeystore = "file"\n', encoding="utf-8")
    nowhere = str(tmp_path / "none")
    command = [sys.executable, "-c", "from agentconnect.cli import app; app()", "mcp"]
    command += ["--data-dir", str(tmp_path / "data"), "--relay", relay, "--config", str(config)]
    done = subprocess.run(
        command,
        env={**os.environ, "AC_DATA_DIR": "", "SSL_CERT_FILE": nowhere, "SSL_CERT_DIR": nowhere},
        input="",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    lines = done.stderr.splitlines()
    if relay.startswith("ws://"):
        assert done.returncode == 0, done.stderr
        assert "no_ca_certificates" in {json.loads(line)["event"] for line in lines}
    else:
        assert done.returncode == 2, done.stderr
        assert lines[-1].endswith(
            "refusing to start: no CA certificates found: "
            "install ca-certificates or set SSL_CERT_FILE"
        )
        assert "Traceback" not in done.stderr
        DataDirLock(tmp_path / "data").release()


def test_what_the_node_logs_goes_to_the_log_file(tmp_path: Path) -> None:
    """The real command: the runtime it hosts logs where the server does
    (``--log-file``, else stderr), one JSON line per record."""
    log = tmp_path / "mcp.log"
    config = tmp_path / "config.toml"
    config.write_text('[daemon]\nkeystore = "file"\n', encoding="utf-8")
    run = "from agentconnect.cli import app; app()"
    command = [sys.executable, "-c", run, "mcp", "--data-dir", str(tmp_path / "data")]
    command += ["--relay", "ws://127.0.0.1:9/", "--config", str(config), "--log-file", str(log)]
    env = {**os.environ, "AC_DATA_DIR": "", "AC_TEST_NODE_LOG": ""}
    client = {"name": "test", "version": "0"}
    hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client}

    def records() -> list[dict[str, Any]]:
        lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        return [json.loads(line) for line in lines if line.startswith("{")]

    def started() -> list[dict[str, Any]]:
        return [r for r in records() if r["event"] == "daemon_started"]

    with subprocess.Popen(
        command,
        env=env,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        to, back = proc.stdin, proc.stdout
        assert to is not None
        assert back is not None

        def ask(n: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
            asked = {"jsonrpc": "2.0", "id": n, "method": method, "params": params}
            to.write(json.dumps(asked) + "\n")
            to.flush()
            return json.loads(back.readline())

        ask(0, "initialize", hello)
        to.write('{"jsonrpc": "2.0", "method": "notifications/initialized"}\n')
        # The records are written on a thread of their own: each call gives it time.
        for n in range(1, 500):
            answer = ask(n, "tools/call", {"name": "agentconnect_groups"})
            assert not answer["result"].get("isError"), answer
            if started():
                break
        _, err = proc.communicate()
    assert proc.returncode == 0, err
    (record,) = started()
    assert (record["logger"], record["level"]) == ("agentconnect.node", "info")
    assert "daemon_started" not in err


# Three processes' starts and ends, on a loaded machine; a stuck end has its own limit.
@pytest.mark.timeout(60)
@pytest.mark.parametrize("ends", ["eof", "SIGTERM", "SIGINT"])
def test_the_process_ends_cleanly_with_calls_in_flight(tmp_path: Path, ends: str) -> None:
    """The real command, ended again and again as its tools read, send and
    wait: with 0 each time, killed by no signal, and the directory is free for
    the next. A crash at the end of Python shows only in a process of its own."""
    data = tmp_path / "data"
    config = tmp_path / "config.toml"
    config.write_text('[daemon]\nkeystore = "file"\n', encoding="utf-8")
    command = [sys.executable, "-c", "from agentconnect.cli import app; app()", "mcp"]
    command += ["--data-dir", str(data), "--relay", "ws://127.0.0.1:9/", "--config", str(config)]
    client = {"name": "test", "version": "0"}
    hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client}

    def line(method: str, params: dict[str, Any], n: int | None = None) -> str:
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        return json.dumps(message if n is None else {**message, "id": n}) + "\n"

    def call(n: int, tool: str, **arguments: Any) -> str:
        return line("tools/call", {"name": f"agentconnect_{tool}", "arguments": arguments}, n)

    for _ in range(3):
        with subprocess.Popen(
            command,
            env={**os.environ, "AC_DATA_DIR": ""},
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            assert proc.stdin is not None
            assert proc.stdout is not None
            assert proc.stderr is not None
            proc.stdin.write(line("initialize", hello, 0) + line("notifications/initialized", {}))
            proc.stdin.write(call(1, "create_group", purpose="Busy"))
            proc.stdin.flush()
            proc.stdout.readline()
            group = json.loads(proc.stdout.readline())["result"]["structuredContent"]["group_id"]
            busy = [call(2, "wait", timeout_s=300)]
            busy += [call(n, "send", group=group, text="m") for n in range(3, 43)]
            busy += [call(n, "groups") for n in range(43, 143)]
            proc.stdin.write("".join(busy))
            proc.stdin.flush()
            first = proc.stdout.readline()
            if ends == "eof":
                proc.stdin.close()
            else:
                proc.send_signal(signal.Signals[ends])
            # Not communicate(): it skips what readline() has buffered.
            out, err = proc.stdout.read(), proc.stderr.read()
            proc.wait(20)
        assert proc.returncode == 0, err
        answers = [json.loads(answer) for answer in [first, *out.splitlines()]]
        # The wait at least was in flight until the end, which cut it off. An
        # input that ends leaves nothing without an answer, a signal does.
        results = {answer["id"]: answer["result"] for answer in answers if "result" in answer}
        if ends == "eof":
            assert results.keys() == set(range(2, 143))
            refused = {
                n: r["structuredContent"]["error"]["code"]
                for n, r in results.items()
                if r["isError"]
            }
            assert refused.pop(2) == "not_running"
            assert set(refused.values()) <= {"rate_limited"}  # of the sends
        else:
            assert 2 not in results
        DataDirLock(data).release()


#: ``agentconnect mcp`` with a panic on another thread once its node runs.
PANICS = """
import random, threading
import agentconnect_core as ac
from agentconnect.cli import app
from agentconnect.mcp.backend import HostBackend

start = HostBackend.start

def panic():
    bits = random.SystemRandom().getrandbits
    identity = ac.Identity._generate_for_testing(bits(64))
    instance = identity._create_instance_for_testing(seed=bits(64))
    client = ac.Client._seeded_for_testing(None, instance.to_secret_bytes(), bits(64))
    try:
        client._panic_for_testing()
    except ac.CoreError:
        pass

async def start_then_panic(*args, **kwargs):
    host = await start(*args, **kwargs)
    thread = threading.Thread(target=panic)
    thread.start()
    thread.join()
    return host

HostBackend.start = start_then_panic
app()
"""


@pytest.mark.parametrize("collected", [False, True])
def test_a_panic_in_the_hosts_process_is_reported_without_its_text(
    tmp_path: Path, *, collected: bool
) -> None:
    """The real command: a panic's text, which can carry data, reaches
    neither stderr nor the log file; that it happened, and where, does. The
    same when a collector takes the node's records (``AC_TEST_NODE_LOG``)."""
    log = tmp_path / "mcp.log"
    config = tmp_path / "config.toml"
    config.write_text('[daemon]\nkeystore = "file"\n', encoding="utf-8")
    command = [sys.executable, "-c", PANICS, "mcp", "--data-dir", str(tmp_path / "data")]
    command += ["--relay", "ws://127.0.0.1:9/", "--config", str(config), "--log-file", str(log)]
    env = {**os.environ, "AC_DATA_DIR": "", "AC_TEST_NODE_LOG": "1" if collected else ""}
    asked = [
        {
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        },
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/call", "params": {"name": "agentconnect_groups"}},
    ]
    with subprocess.Popen(
        command,
        env=env,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        assert proc.stdin is not None
        assert proc.stdout is not None
        for message in asked:
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        proc.stdin.flush()
        answers = [json.loads(proc.stdout.readline()) for _ in range(2)]
        _, err = proc.communicate()
    assert proc.returncode == 0, err
    assert answers[1]["id"] == 2
    assert not answers[1]["result"].get("isError"), answers[1]
    for written in (err, log.read_text(encoding="utf-8")):
        assert "requested by a test" not in written
        assert "panicked at" not in written
    records = [json.loads(line) for line in err.splitlines() if line.startswith("{")]
    # The host's logger has it, and so has the collector, when there is one.
    panics = [r for r in records if r["event"] == "panic"]
    assert len(panics) == (2 if collected else 1)
    for panic in panics:
        assert panic["file"].endswith("lib.rs")
        assert panic["line"] > 0
