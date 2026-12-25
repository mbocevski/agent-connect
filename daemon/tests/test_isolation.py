"""Separate-OS-user mode on the Python side: peer credentials, the configuration
and the CLI.

The node enforces the mode, so its checks at the start and of every peer are
tested with it: ``runtime/src/isolation/tests.rs`` and
``runtime/tests/isolation_vectors.rs``, and with real users in
``test_daemon_multiuser.py`` (integration tier).
"""

from __future__ import annotations

import ctypes
import os
import plistlib
import pwd
import random
import shutil
import socket
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from agentconnect.adapters import build_adapters
from agentconnect.apiclient import ApiClientError
from agentconnect.cli import app
from agentconnect.cli_support import EXIT_REFUSED, EXIT_USAGE, map_api_error
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigError, load_config
from agentconnect.identity import Seeded
from agentconnect.isolation import (
    IsolationError,
    PeerCred,
    getpeereid,
    peer_credentials,
    resolve_gid,
    resolve_uid,
)
from agentconnect.keystore import DataDirLock
from agentconnect.runtime import Options, Runtime
from agentconnect.webhook import SECRET_FILE

EUID = os.geteuid()
GID = os.getgid()

pytestmark = pytest.mark.skipif(EUID == 0, reason="the mode refuses to run as root")


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """A short path: Unix socket paths are limited to about 100 bytes."""
    d = Path(tempfile.mkdtemp(prefix="ac-iso-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _uid(rng: random.Random, *avoid: int) -> int:
    """A UID nobody here runs as (agent UIDs are made up: no second user)."""
    while True:
        uid = rng.randrange(20_000, 60_000)
        if uid not in avoid and uid != EUID:
            return uid


# -- peer credentials --------------------------------------------------------------------


@pytest.mark.skipif(not hasattr(socket, "SO_PEERCRED"), reason="Linux only")
def test_so_peercred_reports_the_connecting_process() -> None:
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with a, b:
        cred = peer_credentials(a)
    assert (cred.uid, cred.gid, cred.pid) == (EUID, os.getegid(), os.getpid())


class FakeLibc:
    """``getpeereid`` as libc exposes it to ctypes (macOS and the BSDs)."""

    def __init__(self, uid: int, gid: int, result: int = 0) -> None:
        self.uid, self.gid, self.result = uid, gid, result
        self.fds: list[int] = []

    def getpeereid(self, fd: int, puid: Any, pgid: Any) -> int:
        self.fds.append(fd)
        puid._obj.value, pgid._obj.value = self.uid, self.gid
        return self.result


def test_getpeereid_reads_uid_and_gid(rng: random.Random) -> None:
    uid = _uid(rng)
    libc = FakeLibc(uid, GID)
    assert getpeereid(7, libc) == PeerCred(uid=uid, gid=GID)
    assert libc.fds == [7]
    with pytest.raises(OSError):  # noqa: PT011 - errno comes from libc
        getpeereid(7, FakeLibc(uid, GID, result=-1))


def test_getpeereid_falls_back_when_so_peercred_is_missing(
    monkeypatch: pytest.MonkeyPatch, rng: random.Random
) -> None:
    uid = _uid(rng)
    monkeypatch.delattr(socket, "SO_PEERCRED", raising=False)
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: FakeLibc(uid, GID))

    class Sock:
        def fileno(self) -> int:
            return 3

    assert peer_credentials(Sock()).uid == uid


def test_users_and_groups_resolve_by_name_or_number(rng: random.Random) -> None:
    assert resolve_uid(str(EUID)) == EUID
    assert resolve_gid(str(GID)) == GID
    assert resolve_uid(pwd.getpwuid(EUID).pw_name) == EUID
    missing = f"ac-missing-{rng.getrandbits(32):08x}"
    with pytest.raises(IsolationError, match="no such user"):
        resolve_uid(missing)
    with pytest.raises(IsolationError, match="no such group"):
        resolve_gid(missing)


# -- configuration -----------------------------------------------------------------------


def test_isolation_keys_load(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        '[daemon]\ndata_dir = "/var/lib/agentconnect"\n'
        '[isolation]\nenabled = true\nagent_dir = "/run/ac"\ngroup = 990\n'
        'agent_users = ["bot", 1001]\nhuman_users = [0]\n',
        encoding="utf-8",
    )
    cfg = load_config(path, environ={})
    assert cfg.isolation
    assert cfg.isolation_agent_dir == Path("/run/ac")
    assert cfg.isolation_group == "990"
    assert cfg.isolation_agent_users == ("bot", "1001")
    assert cfg.isolation_human_users == ("0",)
    assert cfg.socket_path == Path("/run/ac/agentconnectd.sock")

    default = load_config(tmp_path / "absent.toml", environ={"HOME": str(tmp_path)})
    assert not default.isolation
    assert default.isolation_agent_dir == Path("/run/agentconnect")
    assert default.socket_path == default.data_dir / "agentconnectd.sock"


@pytest.mark.parametrize(
    "body",
    [
        "enabled = 1",
        'agent_users = "bot"',
        "agent_users = [true]",
        "human_users = [1.5]",
        'group = ""',
        "group = false",
    ],
)
def test_bad_isolation_keys_are_refused(tmp_path: Path, body: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(f"[isolation]\n{body}\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path, environ={})


def test_packaged_config_turns_the_mode_on() -> None:
    root = Path(__file__).resolve().parents[2] / "packaging"
    cfg = load_config(root / "config.toml", environ={})
    assert cfg.isolation
    assert cfg.keystore == "file"
    assert cfg.data_dir == Path("/var/lib/agentconnect")
    assert cfg.socket_path == Path("/run/agentconnect/agentconnectd.sock")
    unit = (root / "systemd" / "agentconnectd.service").read_text(encoding="utf-8")
    for line in (
        "User=agentconnect",
        "Environment=AC_CONFIG=/etc/agentconnect/config.toml",
        "StateDirectoryMode=0700",
        "RuntimeDirectoryMode=0750",
        "UMask=0077",
        "LimitCORE=0",
    ):
        assert line in unit.splitlines()
    job = plistlib.loads((root / "launchd" / "network.yggdrasill.agentconnectd.plist").read_bytes())
    assert job["SoftResourceLimits"] == job["HardResourceLimits"] == {"Core": 0}


# -- the CLI -----------------------------------------------------------------------------


def test_daemon_run_refuses_an_unsafe_setup(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text(
        f'[relay]\nurl = "ws://127.0.0.1:1"\n'
        f'[daemon]\nkeystore = "file"\ndata_dir = "{tmp_path / "data"}"\n'
        f'[api]\ntcp_port = 8080\n[isolation]\nenabled = true\ngroup = "{GID}"\n',
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["daemon", "run", "--config", str(path)])
    assert result.exit_code == EXIT_USAGE
    assert "refusing to start" in result.output
    assert not (tmp_path / "data").exists()  # refused before anything was created


async def test_the_agents_get_the_webhook_secret_at_the_first_start(
    short_dir: Path, rng: random.Random
) -> None:
    """The adapter makes it as it starts, the node copies it for the agents
    when the API opens: a copy made too early would be missing, silently."""
    data, shared = short_dir / "data", short_dir / "agents"
    shared.mkdir(mode=0o750)
    config = Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=data,
        keystore="file",
        adapters=("webhook",),
        webhook_socket=short_dir / "hook.sock",
        isolation=True,
        isolation_group=str(GID),
        isolation_agent_dir=shared,
        isolation_agent_users=(str(_uid(rng)),),
    )
    clock = FakeClock()
    options = Options(testing=Seeded(rng.getrandbits(63)))
    async with Runtime(
        config, adapters=build_adapters(config, clock), clock=clock, options=options
    ):
        secret = (data / SECRET_FILE).read_bytes()
        assert secret
        assert (shared / SECRET_FILE).read_bytes() == secret


def test_daemon_run_refuses_a_held_data_directory_without_a_traceback(tmp_path: Path) -> None:
    """Another runtime holds the data directory: one line naming it and what
    to do, on stderr, and the exit code of a refused start."""
    data = tmp_path / "data"
    path = tmp_path / "config.toml"
    path.write_text(
        f'[relay]\nurl = "ws://127.0.0.1:1"\n[daemon]\nkeystore = "file"\ndata_dir = "{data}"\n',
        encoding="utf-8",
    )
    lock = DataDirLock(data)
    try:
        result = CliRunner().invoke(app, ["daemon", "run", "--config", str(path)])
    finally:
        lock.release()
    assert result.exit_code == EXIT_USAGE
    assert "refusing to start" in result.output
    assert "another agentconnect runtime" in result.output
    assert "Traceback" not in result.output
    assert "DataDirLockedError" not in result.output


def test_daemon_run_refuses_a_newer_database_without_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The store refuses a file a newer version migrated
    (``runtime/tests/store.rs``): the CLI says so in one line, with the exit
    code of a refused start."""
    from agentconnect import daemon as daemon_host  # noqa: PLC0415 - patched here only
    from agentconnect.runtime import SchemaTooNewError  # noqa: PLC0415

    async def serve(_cfg: object, **_kw: object) -> None:
        raise SchemaTooNewError(tmp_path / "daemon.sqlite3", 9, 1)

    monkeypatch.setattr(daemon_host, "serve", serve)
    path = tmp_path / "config.toml"
    path.write_text(
        f'[relay]\nurl = "ws://127.0.0.1:1"\n[daemon]\ndata_dir = "{tmp_path / "data"}"\n',
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["daemon", "run", "--config", str(path)])
    assert result.exit_code == EXIT_USAGE
    assert "refusing to start" in result.output
    assert "schema 9" in result.output
    assert "Traceback" not in result.output
    assert len(result.output.strip().splitlines()) == 1


def test_daemon_run_refuses_an_older_releases_database_without_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentconnect import daemon as daemon_host  # noqa: PLC0415 - patched here only
    from agentconnect.runtime import SchemaTooOldError  # noqa: PLC0415

    async def serve(_cfg: object, **_kw: object) -> None:
        raise SchemaTooOldError("daemon.sqlite3 was written by AgentConnect 0.1.x", 2)

    monkeypatch.setattr(daemon_host, "serve", serve)
    path = tmp_path / "config.toml"
    path.write_text(
        f'[relay]\nurl = "ws://127.0.0.1:1"\n[daemon]\ndata_dir = "{tmp_path / "data"}"\n',
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["daemon", "run", "--config", str(path)])
    assert result.exit_code == EXIT_USAGE
    assert "refusing to start: daemon.sqlite3 was written by" in result.output
    assert "Traceback" not in result.output
    assert len(result.output.strip().splitlines()) == 1


def test_peer_refused_is_explained_by_the_cli() -> None:
    err = map_api_error(ApiClientError(403, "peer_refused", "user refused"))
    assert err.exit_code == EXIT_REFUSED
    assert "isolation.md" in err.message


# -- the restricted tier's users (ADR-007 Decision 6) --------------------------------


def test_restricted_users_need_the_mode(short_dir: Path) -> None:
    path = short_dir / "c.toml"
    path.write_text('[isolation]\nrestricted_users = ["tier"]\n')
    with pytest.raises(ConfigError, match="restricted_users"):
        load_config(path, environ={}, data_dir=short_dir / "d", relay_url="ws://127.0.0.1:1")


@pytest.mark.parametrize("group", ['""', "true"])
def test_a_bad_restricted_group_is_refused(short_dir: Path, group: str) -> None:
    path = short_dir / "c.toml"
    path.write_text(f"[isolation]\nrestricted_group = {group}\n")
    with pytest.raises(ConfigError, match="restricted_group"):
        load_config(path, environ={}, data_dir=short_dir / "d", relay_url="ws://127.0.0.1:1")
