"""The separate daemon as a process of its own, `agentconnect daemon run`, on
the Rust node and without a relay. The scenarios with a relay are in
harness/tests/test_api.py."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest

import agentconnect_core as ac
from agentconnect import daemon as daemon_host
from agentconnect.apiclient import ApiClient
from agentconnect.config import load_config
from agentconnect.keystore import DataDirLock
from agentconnect.runtime import ConfigError
from agentconnect.tokens import API_TOKEN_FILE

#: ``agentconnect daemon run`` with a panic on another thread once its node runs.
PANICS = """
import random, threading
import agentconnect_core as ac
from agentconnect.cli import app
from agentconnect.runtime import Runtime

start = Runtime.start

def panic():
    bits = random.SystemRandom().getrandbits
    identity = ac.Identity._generate_for_testing(bits(64))
    instance = identity._create_instance_for_testing(seed=bits(64))
    client = ac.Client._seeded_for_testing(None, instance.to_secret_bytes(), bits(64))
    try:
        client._panic_for_testing()
    except ac.CoreError:
        pass

async def start_then_panic(self):
    await start(self)
    thread = threading.Thread(target=panic)
    thread.start()
    thread.join()

Runtime.start = start_then_panic
app()
"""


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """A directory whose sockets are bound where they are named: pytest's
    paths can be too long for a socket, which is then bound elsewhere."""
    path = Path(tempfile.mkdtemp(prefix="ac-", dir="/tmp"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def config(tmp_path: Path, short_dir: Path) -> Path:
    """Every adapter of the daemon's own, but A2A."""
    path = tmp_path / "config.toml"
    path.write_text(
        '[relay]\nurl = "ws://127.0.0.1:9/"\n'
        f'[daemon]\ndata_dir = "{tmp_path / "data"}"\nkeystore = "file"\n'
        'adapters = ["webhook", "sse", "mcp"]\n'
        '[webhook]\ncallback_url = "http://127.0.0.1:9/hook"\n'
        f'[api]\nsocket = "{short_dir / "api.sock"}"\n',
        encoding="utf-8",
    )
    return path


Run = Callable[[str], tuple[subprocess.Popen[str], list[str]]]


@pytest.fixture
def run(config: Path) -> Iterator[Run]:
    """Start `daemon run` by a script; back once its API listens, with the
    lines it logged until then."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AC_")}
    started: list[subprocess.Popen[str]] = []

    def start(script: str) -> tuple[subprocess.Popen[str], list[str]]:
        proc = subprocess.Popen(
            [sys.executable, "-c", script, "daemon", "run", "--config", str(config)],
            env=env,
            text=True,
            stderr=subprocess.PIPE,
        )
        started.append(proc)
        assert proc.stderr is not None
        lines: list[str] = []
        for line in proc.stderr:
            lines.append(line)
            if '"api_listening"' in line:
                return proc, lines
        pytest.fail(f"the daemon didn't start: {lines}")

    yield start
    for proc in started:
        proc.kill()
        proc.communicate()


def _stopped(proc: subprocess.Popen[str]) -> str:
    """SIGTERM, as systemd stops it: what it logged from then on."""
    proc.send_signal(signal.SIGTERM)
    # Not `communicate`: it would lose the lines read ahead with the last one.
    assert proc.stderr is not None
    err = proc.stderr.read()
    assert proc.wait(30) == 0, err
    return err


def test_it_logs_a_panic_without_its_text_and_its_listing_manager_runs(
    run: Run, config: Path
) -> None:
    """What the node logs is on stderr, and a panic there is reported by its
    place only: its text can carry data. The listing manager answers, and
    nothing told the human that rules don't count."""
    proc, lines = run(PANICS)
    client = ApiClient(load_config(config))
    assert client.request("GET", "/v0/listing") == {"listing": None}
    assert "rules_inert" not in json.dumps(client.request("GET", "/v0/events?after=0"))
    written = "".join(lines) + _stopped(proc)
    assert "requested by a test" not in written
    assert "panicked at" not in written
    records = [json.loads(line) for line in written.splitlines()]
    assert {"daemon_started", "daemon_stopped"} <= {r["event"] for r in records}
    # Everything comes through the daemon's own log, which redacts it again. A
    # panic comes straight from the hook, and through the log too unless its
    # queue is busy just then: a thread that panics never waits for it.
    panics = [r for r in records if r["event"] == "panic"]
    assert [r for r in panics if "logger" not in r]
    assert len(panics) <= 2
    assert all(r["file"].endswith("lib.rs") for r in panics)
    assert {r["logger"] for r in records if r not in panics} == {"agentconnect.node"}


def refused(config: Path) -> str:
    """What ``daemon run`` says on stderr as it refuses to start."""
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            "from agentconnect.cli import app; app()",
            "daemon",
            "run",
            "--config",
            str(config),
        ],
        env={k: v for k, v in os.environ.items() if not k.startswith("AC_")},
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 2, done.stderr
    # One line besides the log's.
    (said,) = [line for line in done.stderr.splitlines() if not line.startswith("{")]
    assert "refusing to start: " in said
    return said


def test_a_config_the_node_refuses_is_one_line_and_exit_2(config: Path, tmp_path: Path) -> None:
    keys = tmp_path / "keys.json"
    keys.write_text("not JSON", encoding="utf-8")
    text = config.read_text(encoding="utf-8")
    config.write_text(f'{text}[a2a]\ncard_keys_file = "{keys}"\n', encoding="utf-8")
    said = refused(config)
    assert "the card keys file" in said
    assert "didn't load: it isn't JSON" in said


@pytest.mark.parametrize("name", ["api-token", "human-token"])
def test_a_token_file_others_can_read_is_one_line_and_exit_2(
    config: Path, tmp_path: Path, name: str
) -> None:
    data = load_config(config, environ={}).data_dir
    data.mkdir(mode=0o700)
    token = secrets.token_hex(8)
    (data / name).write_text(token, encoding="ascii")
    (data / name).chmod(0o644)
    said = refused(config)
    assert f"{name} must be owned by this user with mode 0600" in said
    assert token not in said


@pytest.mark.parametrize(
    ("key", "content", "why"),
    [
        ("local_agent_token_file", None, "can't be read: No such file or directory"),
        ("local_agent_token_file", b"\xe9", "isn't UTF-8 text"),
        ("card_keys_file", None, "didn't load: it can't be read"),
        ("card_keys_file", b"", "didn't load: it isn't JSON"),
        ("card_keys_file", b"\xe9", "didn't load: it isn't JSON"),
    ],
)
def test_a_local_agents_file_that_cant_be_used_is_one_line_and_exit_2(
    config: Path, tmp_path: Path, key: str, content: bytes | None, why: str
) -> None:
    # Hex alone can be a JSON number (digits, or digits around one `e`); no JSON
    # value starts with `x`.
    file, inside = tmp_path / "file", "x" + secrets.token_hex(8)
    if content is not None:
        file.write_bytes(inside.encode("ascii") + content)
    text = config.read_text(encoding="utf-8")
    a2a = f'[a2a]\nlocal_agent_url = "http://127.0.0.1:9/"\n{key} = "{file}"\n'
    config.write_text(text + a2a, encoding="utf-8")
    said = refused(config)
    assert str(file) in said
    assert why in said
    assert inside not in said


#: ``agentconnect daemon run`` that stops as soon as it runs.
RUNS_ONCE = """
import asyncio, os, signal
from agentconnect.cli import app
from agentconnect.runtime import Runtime

start = Runtime.start

async def start_then_signalled(self):
    await start(self)
    asyncio.get_running_loop().call_soon(os.kill, os.getpid(), signal.SIGTERM)

Runtime.start = start_then_signalled
app()
"""


#: The same, with a node whose stop is overdue.
OVERDUE = """
import agentconnect_core
from agentconnect.runtime import Runtime

stop = Runtime.stop

async def overdue(self, **waits):
    stopped = self._stopped
    await stop(self, **waits)
    if not stopped:
        raise agentconnect_core.StopOverdueError("the stop still waits for the workers (outbox)")

Runtime.stop = overdue
"""


def test_a_stop_that_is_overdue_is_one_line_and_a_failure(config: Path) -> None:
    environ = {k: v for k, v in os.environ.items() if not k.startswith("AC_")}
    done = subprocess.run(
        [sys.executable, "-c", OVERDUE + RUNS_ONCE, "daemon", "run", "--config", str(config)],
        env={**environ, "AC_RELAY_URL": "ws://127.0.0.1:9/"},
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 1, done.stderr
    assert "Traceback" not in done.stderr
    # The node's last log line comes from another thread, before it or after.
    assert "the stop still waits for the workers (outbox)" in done.stderr


@pytest.mark.parametrize("relay", ["wss://relay.example.org", "ws://127.0.0.1:9/"])
def test_without_ca_certificates_only_a_relay_that_needs_them_is_refused(
    config: Path, tmp_path: Path, relay: str
) -> None:
    """On a system without root certificates, such as a slim container."""
    nowhere = str(tmp_path / "none")
    environ = {k: v for k, v in os.environ.items() if not k.startswith("AC_")}
    done = subprocess.run(
        [sys.executable, "-c", RUNS_ONCE, "daemon", "run", "--config", str(config)],
        env={**environ, "AC_RELAY_URL": relay, "SSL_CERT_FILE": nowhere, "SSL_CERT_DIR": nowhere},
        text=True,
        capture_output=True,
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


@pytest.mark.parametrize("nth", range(3))
def test_busy_exits_repeat_cleanly(run: Run, config: Path, nth: int) -> None:
    """Stopped again and again with an event stream open, a delivery poll
    waiting and sends in flight: it exits with 0 each time, killed by no
    signal, and frees the directory for the next start."""
    cfg = load_config(config)

    def attempt(method: str, path: str, body: Any = None) -> None:
        with contextlib.suppress(Exception):  # cut off by the stop
            ApiClient(cfg).request(method, path, body)

    for _ in range(2):
        proc, _ = run("from agentconnect.cli import app; app()")
        gid = ApiClient(cfg).request("POST", "/v0/groups", {"name": f"Busy {nth}"})["group_id"]
        token = (cfg.data_dir / API_TOKEN_FILE).read_text(encoding="ascii").strip()
        transport = httpx.HTTPTransport(uds=str(cfg.socket_path))
        with (
            httpx.Client(transport=transport, base_url="http://x") as http,
            http.stream(
                "GET",
                "/v0/events",
                headers={"authorization": f"Bearer {token}", "accept": "text/event-stream"},
            ) as stream,
            ThreadPoolExecutor(12) as pool,
        ):
            assert stream.status_code == 200
            pool.submit(attempt, "GET", "/v0/deliveries?wait=30")
            for n in range(40):
                pool.submit(attempt, "POST", f"/v0/groups/{gid}/messages", {"text": f"m{n}"})
            _stopped(proc)
        DataDirLock(cfg.data_dir).release()


async def test_it_opens_the_production_way(config: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keys in memory only, and a seed, exist in the test build's open: the
    daemon never gets there, in that build either."""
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
    with pytest.raises(ConfigError, match="opened"):
        await asyncio.wait_for(daemon_host.serve(load_config(config)), 10)
    (given,) = opened
    assert set(given) == {"config_path", "root_owned", "environ", "holder"}
    assert given["holder"] == "daemon"
