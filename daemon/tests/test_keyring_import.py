"""An import and then a start, with a real OS keyring: the daemon's runtime,
`agentconnect mcp` and the embedded SDK each start with the identity that was
imported, whichever keystore the import used. Only where a keyring is set up
for it (`AC_KEYRING_TEST=1`: CI's Secret Service and Keychain jobs).

This process never reaches a keyring (`KeyringGuard`); the ones it starts do.
On Linux `AC_KEYRING_TEST_BUS` is the address of the D-Bus the keyring made
for the test is on."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore

pytestmark = [
    pytest.mark.skipif(
        "AC_KEYRING_TEST" not in os.environ, reason="needs a keyring made for the test"
    ),
    # Each test starts up to six programs one after another, and one limit
    # covers them all: on a slow macOS runner that passes the usual 10 s.
    pytest.mark.timeout(60),
]

_NO_BUS = "unix:path=/nonexistent/bus"
_CLI = "from agentconnect.cli import app; app()"
_DAEMON = """
import asyncio, sys
from pathlib import Path
from agentconnect.config import load_config
from agentconnect.runtime import Runtime
asyncio.run(Runtime(load_config(Path(sys.argv[1]))).stop())
"""
_SDK = """
import asyncio, sys
from agentconnect_sdk import AgentConnect
async def main():
    config = {"config": sys.argv[2]} if len(sys.argv) > 2 else {}
    agent = AgentConnect.embedded(
        "bot", data_dir=sys.argv[1], relay="ws://127.0.0.1:9", **config
    )
    await agent.start()
    await agent.aclose()
asyncio.run(main())
"""


def run(code: str, *args: str, keyring: bool = True, input: str = "") -> Any:
    """Run ``code`` in a session with the keyring, or in one without (on
    Linux: the Keychain can't be put out of reach)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AC_")}
    # Else the CLI frames an error to the terminal's width, in colour on GitHub.
    env["TYPER_STANDARD_TRACEBACK"] = "1"
    if sys.platform == "linux":
        bus = os.environ["AC_KEYRING_TEST_BUS"] if keyring else _NO_BUS
        env["DBUS_SESSION_BUS_ADDRESS"] = bus
    return subprocess.run(
        [sys.executable, "-c", code, *args],
        input=input,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )


@pytest.fixture
def data(tmp_path: Path) -> Generator[Path]:
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    yield data
    # This run's own entries: they are under its fresh directory's path.
    names = ("identity", "instance", "db_key")
    in_the_keyring(data, f"[k.delete(n) for n in {names}]")


def in_the_keyring(data: Path, what: str) -> str:
    """What the Python expression ``what`` gives, ``k`` being the keyring's
    entries of ``data``."""
    code = (
        "import sys; from agentconnect.keystore import KeyringKeystore; "
        f"k = KeyringKeystore(sys.argv[1]); print({what})"
    )
    done = run(code, str(data.resolve()))
    assert done.returncode == 0, done.stderr
    return str(done.stdout).strip()


def write_config(data: Path, keystore: str = "auto") -> str:
    path = data.parent / "config.toml"
    path.write_text(
        '[relay]\nurl = "ws://127.0.0.1:9"\n'
        f'[daemon]\ndata_dir = "{data}"\nkeystore = "{keystore}"\n',
        encoding="utf-8",
    )
    return str(path)


def import_new(data: Path, config: str, *, keyring: bool) -> str:
    """Import a new identity into ``data``: its id."""
    identity = ac.Identity.generate()
    file, code = ac.wrap_identity_export(identity)
    (data.parent / "file").write_bytes(file)
    args = ("identity", "import", str(data.parent / "file"), "--config", config, "--json")
    done = run(_CLI, *args, keyring=keyring, input=f"{code}\n")
    assert done.returncode == 0, done.stdout + done.stderr
    return identity.id


def start(kind: str, data: Path, config: str, *, keyring: bool) -> Any:
    if kind == "daemon":
        return run(_DAEMON, config, keyring=keyring)
    if kind == "sdk":
        return run(_SDK, str(data), keyring=keyring)
    # Its input ends at once, and so does the server.
    args = ("mcp", "--data-dir", str(data), "--relay", "ws://127.0.0.1:9")
    return run(_CLI, *args, keyring=keyring)


def start_with(kind: str, data: Path, config: str) -> Any:
    """:func:`start`, the config file passed to every host."""
    if kind == "daemon":
        return run(_DAEMON, config)
    if kind == "sdk":
        return run(_SDK, str(data), config)
    return run(_CLI, "mcp", "--data-dir", str(data), "--config", config)


def exported(data: Path, config: str) -> str:
    out = data.parent / "out"
    out.unlink(missing_ok=True)
    done = run(_CLI, "identity", "export", "--out", str(out), "--config", config, "--json")
    assert done.returncode == 0, done.stdout + done.stderr
    return str(json.loads(done.stdout)["identity"])


@pytest.mark.parametrize("kind", ["daemon", "mcp", "sdk"])
def test_an_import_into_the_keyring_starts_from_it(data: Path, kind: str) -> None:
    config = write_config(data)
    identity = import_new(data, config, keyring=True)
    assert (data / "keystore-kind").read_text() == "keyring\n"
    assert not (data / "keys").exists()
    if sys.platform == "linux":
        refused = start(kind, data, config, keyring=False)
        assert refused.returncode != 0
        assert "keeps its keys in the OS keyring" in refused.stderr
    done = start(kind, data, config, keyring=True)
    assert done.returncode == 0, done.stderr
    assert exported(data, config) == identity
    assert not (data / "keys").exists()


@pytest.mark.parametrize("kind", ["daemon", "mcp", "sdk"])
def test_an_import_into_key_files_starts_from_them(data: Path, kind: str) -> None:
    """Imported with `keystore = "file"`, or on Linux in a session without a
    keyring; the start has the default and a keyring to use."""
    without = sys.platform == "linux"
    identity = import_new(
        data, write_config(data, "auto" if without else "file"), keyring=not without
    )
    assert (data / "keystore-kind").read_text() == "file\n"
    config = write_config(data)
    done = start(kind, data, config, keyring=True)
    assert done.returncode == 0, done.stderr
    assert exported(data, config) == identity
    assert in_the_keyring(data, "k.get('identity') is None") == "True"


def test_keys_of_an_earlier_directory_at_the_path_arent_exported(data: Path) -> None:
    """The keyring's entries belong to the path and outlive a directory that
    was deleted: a new one there in key files is exported as itself."""
    config = write_config(data)
    old = import_new(data, config, keyring=True)
    for left in data.iterdir():
        left.unlink()
    new = import_new(data, write_config(data, "file"), keyring=True)
    assert new != old
    assert exported(data, write_config(data)) == new


def test_pythons_keyring_settings_choose_nothing(
    data: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The variable that turns Python's `keyring` off for the import only."""
    config = write_config(data)
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
    identity = import_new(data, config, keyring=True)
    monkeypatch.delenv("PYTHON_KEYRING_BACKEND")
    done = start("daemon", data, config, keyring=True)
    assert done.returncode == 0, done.stderr
    assert exported(data, config) == identity


@pytest.mark.parametrize("right", ["keyring", "file"])
@pytest.mark.parametrize("kind", ["daemon", "mcp", "sdk"])
def test_the_advice_for_two_identities_settles_it(data: Path, kind: str, right: str) -> None:
    """An identity in both places and no record: refused, with what to do. Doing
    that starts the identity named, and every later start without it too."""
    config = write_config(data)
    identities = {"keyring": import_new(data, config, keyring=True)}
    (data / "keystore-kind").unlink()
    in_files = ac.Identity.generate()
    FileKeystore(data / "keys").put("identity", in_files.secret_bytes())
    identities["file"] = in_files.id

    refused = start(kind, data, config, keyring=True)
    assert refused.returncode != 0
    if kind == "mcp":
        assert refused.returncode == 2
        assert len(refused.stderr.strip().splitlines()) == 1
    assert in_files.fingerprint in refused.stderr
    assert 'Set daemon.keystore to "keyring" or "file" in a config file' in refused.stderr
    assert "(--config, or config= in the SDK)" in refused.stderr
    assert not (data / "keystore-kind").exists()

    done = start_with(kind, data, write_config(data, right))
    assert done.returncode == 0, done.stderr
    assert (data / "keystore-kind").read_text() == f"{right}\n"
    config = write_config(data)
    done = start(kind, data, config, keyring=True)
    assert done.returncode == 0, done.stderr
    assert exported(data, config) == identities[right]
