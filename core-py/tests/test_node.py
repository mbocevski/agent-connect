"""The Rust runtime's node, opened from Python (ADR-011 phase 3): a node
opens a data directory, starts on the binding's own runtime and stops,
closing its databases and releasing the data directory's lock before its
awaitable resolves.

Each node here opens a fresh data directory, where it makes its identity
and database key in the key files the config names (``daemon.keystore =
"file"``); nothing listens on the relay's address, so its link only
retries."""

from __future__ import annotations

import asyncio
import base64
import gc
import json
import os
import random
import re
import subprocess
import sys
import threading
import weakref
from pathlib import Path
from typing import Any, cast

import pytest

import agentconnect_core as ac


def _tables(data: Path) -> dict[str, Any]:
    return {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }


def _open(data: Path, *, holder: str = "daemon") -> ac.Node:
    """A node as a production host opens it, its keys in ``data``'s
    key files."""
    return ac.Node.open(
        json.dumps(_tables(data)),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
        holder=holder,
    )


def _db_key(data: Path) -> bytes:
    """The database key the node made, as its key file keeps it."""
    return (data / "keys" / "db_key").read_bytes()


async def test_a_node_opens_starts_and_stops(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    assert node.is_open
    assert node.me.startswith("ac:v0:")
    node.start()
    assert repr(node) == "Node(running)"
    await node.stop()
    assert not node.is_open
    assert repr(node) == "Node(stopped)"
    with pytest.raises(RuntimeError, match="stopped"):
        _ = node.me
    await node.stop()  # stopping again does nothing


async def test_a_node_keeps_its_keys_in_the_configured_keystore(tmp_path: Path) -> None:
    """A production node's keys are in the keystore its config names: here
    the key files, mode 0600 in a 0700 ``keys/``, and a node opened again on
    the data directory has the same identity."""
    data = tmp_path / "data"
    node = _open(data)
    me = node.me
    await node.stop()
    keys = data / "keys"
    assert keys.stat().st_mode & 0o777 == 0o700
    names = sorted(p.name for p in keys.iterdir())
    assert {"db_key", "identity", "instance"} <= set(names), names
    assert all((keys / n).stat().st_mode & 0o777 == 0o600 for n in names)
    again = _open(data)
    try:
        assert again.me == me
    finally:
        await again.stop()


def test_a_keystore_that_cant_open_fails_the_node(tmp_path: Path) -> None:
    """A keystore the node can't open fails the open, saying its kind:
    nothing else is opened in its place, neither another keystore nor keys
    held in memory, and the data directory is released."""
    data, elsewhere = tmp_path / "data", tmp_path / "elsewhere"
    data.mkdir()
    elsewhere.mkdir()
    (data / "keys").symlink_to(elsewhere)
    with pytest.raises(ac.KeystoreError, match="keystore"):
        _open(data)
    assert not list(elsewhere.iterdir())
    assert not (data / "daemon.sqlite3").exists()
    tables = _tables(data)
    tables["daemon"]["keystore"] = "memory"
    with pytest.raises(ValueError, match="keystore must be one of"):
        ac.Node.open(
            json.dumps(tables),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
        )


def test_a_keystore_refusal_has_a_type_of_its_own(tmp_path: Path) -> None:
    """For a node and for an import's or export's keys alike. It is still a
    ``RuntimeError``, for whoever catches that."""
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    record = data / "keystore-kind"
    record.write_text("nonsense")
    record.chmod(0o600)
    said = r"^keystore: this data directory's keystore record can't be read"
    with pytest.raises(ac.KeystoreError, match=said) as refused:
        _open(data)
    assert isinstance(refused.value, RuntimeError)
    assert "nonsense" not in str(refused.value)
    with pytest.raises(ac.KeystoreError, match=said):
        ac.IdentityKeys("file", data)


@pytest.mark.parametrize("name", ["db_key", "identity", "instance"])
async def test_a_key_that_cant_be_read_fails_the_node_in_the_keystores_words(
    tmp_path: Path, name: str
) -> None:
    """A keystore that opens and then refuses a key fails the open with its
    own words, which say what to do, and with no key, file name or path in
    them. The key is left as it is."""
    data = tmp_path / "data"
    node = _open(data)
    await node.stop()
    key = data / "keys" / name
    secret = key.read_bytes()
    key.chmod(0o644)
    with pytest.raises(ac.KeystoreError, match=r"^keystore: .*chmod 600") as refused:
        _open(data)
    said = str(refused.value)
    assert str(tmp_path) not in said
    assert name not in said
    assert secret.hex() not in said
    assert key.read_bytes() == secret


def _isolated(data: Path, **isolation: Any) -> dict[str, Any]:
    """``_tables`` with the separate-OS-user mode on: agents under a UID that
    isn't this process's, in this process's own group."""
    tables = _tables(data)
    tables["isolation"] = {
        "enabled": True,
        "agent_dir": str(data.parent / "agent"),
        "group": str(os.getgid()),
        "agent_users": [str(os.geteuid() + 1)],
        **isolation,
    }
    return tables


def _open_tables(tables: dict[str, Any], data: Path, *, root_owned: bool) -> ac.Node:
    return ac.Node.open(
        json.dumps(tables),
        config_path=data.parent / "config.toml",
        root_owned=root_owned,
        environ={},
    )


def _contents(root: Path) -> dict[str, tuple[int, bytes | None]]:
    return {
        str(p.relative_to(root)): (p.lstat().st_mode, p.read_bytes() if p.is_file() else None)
        for p in sorted(root.rglob("*"))
    }


async def test_an_unsafe_separate_os_user_setup_is_refused_before_anything_is_opened(
    short_tmp: Path,
) -> None:
    """A setup the mode can't run safely with (an agent user that doesn't
    exist) fails the open with the Python runtime's message, as an error of
    its own type that is also a ``ValueError``, before the data directory is
    made; one an earlier run left is unchanged."""
    data = short_tmp / "data"
    tables = _isolated(data, agent_users=["no-such-user-ac"])
    with pytest.raises(ac.IsolationError, match=r"^isolation: no such user 'no-such-user-ac'$"):
        _open_tables(tables, data, root_owned=True)
    assert _contents(short_tmp) == {}
    assert issubclass(ac.IsolationError, ValueError)

    await _open(data).stop()
    before = _contents(short_tmp)
    assert "data/human-token" in before
    with pytest.raises(ac.IsolationError, match="no such user"):
        _open_tables(tables, data, root_owned=True)
    assert _contents(short_tmp) == before
    # Checked before the lock: refused for what is wrong with the setup, even
    # while another node holds the directory.
    other = _open(data)
    try:
        with pytest.raises(ac.IsolationError, match="no such user"):
            _open_tables(tables, data, root_owned=True)
    finally:
        await other.stop()


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
@pytest.mark.parametrize("root_owned", [True, False])
async def test_whether_rules_count_is_the_configs_to_say(short_tmp: Path, root_owned: bool) -> None:
    """Standing rules count with the mode on and a config file root owns, and
    not otherwise. A host can't say anything else: the start takes no word
    of it."""
    data = short_tmp / "data"
    node = _open_tables(_isolated(data), data, root_owned=root_owned)
    try:
        for said in ({"rules_active": not root_owned}, {"serves_restricted": True}):
            with pytest.raises(TypeError, match="unexpected keyword"):
                cast(Any, node).start(**said)
        node.start()
        human = (data / "human-token").read_text().strip()
        body = {
            "action": "create",
            "name": "partners",
            "kind": "owner_domain",
            "fields": {"domains": ["example.org"]},
        }
        status, answer = await asyncio.to_thread(
            node.call,
            "POST",
            "/v0/trust/rules/preview",
            token=human,
            restricted_socket=False,
            body=json.dumps(body).encode(),
        )
        if root_owned:
            assert status == 200, answer
        else:
            assert (status, json.loads(answer)["code"]) == (409, "needs_isolation")
    finally:
        await node.stop()


_OPEN_ON_THE_KEYRING = """
import json, sys
import agentconnect_core as ac
data = sys.argv[1]
tables = {"relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
          "daemon": {"data_dir": data, "keystore": "keyring"}}
try:
    ac.Node.open(json.dumps(tables), config_path=data + "-config.toml",
                 root_owned=False, environ={})
except RuntimeError as refused:
    print(refused)
"""


def _refused_on_the_keyring(data: Path) -> str:
    """Why a node on ``data`` with ``keystore = "keyring"`` is refused: in a
    process of its own, with no bus, since it asks whether there is one."""
    done = subprocess.run(
        [sys.executable, "-c", _OPEN_ON_THE_KEYRING, str(data)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={data / 'no-bus'}"},
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


async def test_a_node_keeps_to_the_keystore_it_first_chose(tmp_path: Path) -> None:
    """The data directory records the keystore its first open chose; a
    later open that names another kind is refused, naming both, rather than
    start a second identity there."""
    data = tmp_path / "data"
    node = _open(data)
    await node.stop()
    assert (data / "keystore-kind").read_text() == "file\n"
    assert (data / "keystore-kind").stat().st_mode & 0o777 == 0o600
    assert "keeps its keys in key files" in _refused_on_the_keyring(data)
    again = _open(data)
    await again.stop()


#: Opens a node on the keystore named, with a socket of its own where the
#: session's D-Bus would be, and says how often the node connected there and
#: which keystore it took.
_OPEN_AND_COUNT_THE_KEYRING_CALLS = """
import json, os, socket, sys, threading
bus = socket.socket(socket.AF_UNIX)
bus.bind("")
bus.listen()
os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:abstract=" + bus.getsockname()[1:].decode()
calls = []
def refuse():
    while True:
        connection, _ = bus.accept()
        calls.append(1)
        connection.close()
threading.Thread(target=refuse, daemon=True).start()
import agentconnect_core as ac
data = sys.argv[1]
tables = {"relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
          "daemon": {"data_dir": data, "keystore": sys.argv[2]}}
node = ac.Node.open(json.dumps(tables), config_path=data + "-config.toml",
                    root_owned=False, environ={})
print(bool(calls), open(data + "/keystore-kind").read().strip())
"""


@pytest.mark.skipif(sys.platform != "linux", reason="the Secret Service is Linux's keyring")
@pytest.mark.parametrize(("keystore", "asked"), [("file", False), ("auto", True)])
def test_a_node_on_key_files_never_asks_the_secret_service(
    tmp_path: Path, keystore: str, asked: bool
) -> None:
    """``file`` opens no keyring, so nothing is asked of one; ``auto`` asks,
    and takes key files when there is none to use."""
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            _OPEN_AND_COUNT_THE_KEYRING_CALLS,
            str(tmp_path / "data"),
            keystore,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stdout.strip()) == (0, f"{asked} file"), done.stderr


async def test_the_data_directory_is_locked_while_the_node_is_open(tmp_path: Path) -> None:
    """Another node can't open the data directory until the first stops: its
    lock is released, with both databases closed, before stop resolves."""
    data = tmp_path / "data"
    node = _open(data)
    node.start()
    with pytest.raises(ac.DataDirLockedError):
        _open(data)
    await node.stop()
    # Open again: the lock is free, and the keys stayed in their files.
    again = _open(data)
    await again.stop()


def test_a_card_keys_file_that_doesnt_load_refuses_the_node_without_its_content(
    tmp_path: Path,
) -> None:
    data = tmp_path / "data"
    keys = tmp_path / "card-keys.json"
    keys.write_text("not json, and a secret-looking word: hunter2")
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
        "a2a": {"card_keys_file": str(keys)},
    }
    with pytest.raises(ValueError, match="didn't load: it isn't JSON") as caught:
        ac.Node.open(
            json.dumps(tables),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
            holder="daemon",
        )
    assert "hunter2" not in str(caught.value)


def test_a_card_keys_file_holding_a_private_key_says_so_without_its_kid_or_key(
    tmp_path: Path, rng: random.Random
) -> None:
    secret = base64.urlsafe_b64encode(rng.randbytes(32)).rstrip(b"=").decode()
    kid = f"kid-{rng.getrandbits(32):08x}"
    keys = tmp_path / "card-keys.json"
    jwk = {"kty": "OKP", "crv": "Ed25519", "kid": kid, "d": secret}
    keys.write_text(json.dumps({"keys": [jwk]}))
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(tmp_path / "data"), "keystore": "file"},
        "a2a": {"card_keys_file": str(keys)},
    }
    with pytest.raises(ValueError, match="private key material") as caught:
        ac.Node.open(
            json.dumps(tables),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
            holder="daemon",
        )
    text = str(caught.value)
    assert text == (
        f"the card keys file {keys} didn't load: a key holds private key material (`d`): "
        "pin public keys only"
    )
    assert secret not in text
    assert kid not in text


@pytest.mark.parametrize(
    ("document", "why"),
    [
        ([], "it isn't a JSON object with a `keys` list"),
        ({"kyes": []}, "it has no `keys` list"),
        ({"keys": {}}, "its `keys` isn't a list"),
        ({"keys": []}, "its `keys` list is empty"),
        ({"keys": [{"kid": "hunter2"}]}, "it holds no usable key (entry 1: {reason})"),
    ],
)
def test_a_card_keys_file_that_pins_nothing_refuses_the_node(
    tmp_path: Path, document: object, why: str
) -> None:
    """No card's signature would be checked, and the user believes it is."""
    keys = tmp_path / "card-keys.json"
    keys.write_text(json.dumps(document))
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(tmp_path / "data"), "keystore": "file"},
        "a2a": {"card_keys_file": str(keys)},
    }
    with pytest.raises(ValueError, match="card keys file") as caught:
        ac.Node.open(
            json.dumps(tables),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
            holder="daemon",
        )
    why = why.format(reason="it isn't a public key that can be read")
    assert str(caught.value) == f"the card keys file {keys} didn't load: {why}"


async def test_a_node_dropped_without_a_stop_releases_the_data_directory(
    tmp_path: Path,
) -> None:
    data = tmp_path / "data"
    node = _open(data)
    node.start()
    del node
    gc.collect()
    # The lock is free: a node opens on the data directory again.
    again = _open(data)
    await again.stop()


async def test_a_tests_inner_message_is_a_json_object_and_needs_an_open_node(
    tmp_path: Path,
) -> None:
    """What isn't a JSON object is refused, naming nothing of it, and so is a
    message on a stopped node."""
    node = _open(tmp_path / "data")
    try:
        for fields in ("[]", "not json", '"private words"'):
            with pytest.raises(ValueError, match="must be a JSON object") as e:
                node._queue_inner_for_testing("g", fields)
            assert "private" not in str(e.value)
        assert node._queue_inner_for_testing("g", '{"kind": "a2a.message", "body": {}}')
    finally:
        await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        node._queue_inner_for_testing("g", "{}")


async def test_a_node_starts_once(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    node.start()
    with pytest.raises(RuntimeError, match="starts once"):
        node.start()
    await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        node.start()


async def test_a_database_newer_than_the_runtime_is_refused(
    tmp_path: Path, rng: random.Random
) -> None:
    """A data directory a newer runtime migrated is refused before anything
    is written to it, by the error the host maps to its own."""
    data = tmp_path / "data"
    node = _open(data)
    await node.stop()
    db = ac.Database(str(data / "daemon.sqlite3"), _db_key(data))
    (version,) = db.query("PRAGMA user_version", [])
    db.execute_script(f"PRAGMA user_version = {version[0] + 1};")
    db.close()
    with pytest.raises(ac.SchemaTooNewError) as e:
        _open(data)
    known = version[0]
    assert str(e.value) == (
        f"{data / 'daemon.sqlite3'} was written by a newer AgentConnect (database schema "
        f"{known + 1}; this version knows {known}): run the newer version. A copy of the data "
        "directory from before the upgrade can be restored only if the newer version has sent "
        "and received nothing and no group has changed since"
    )
    assert (e.value.path, e.value.found, e.value.known) == (
        data / "daemon.sqlite3",
        known + 1,
        known,
    )


async def test_a_database_an_older_release_wrote_is_refused(
    tmp_path: Path, rng: random.Random
) -> None:
    """It isn't converted: the release that wrote it could no longer open it.
    The error says how to keep the identity."""
    data = tmp_path / "data"
    node = _open(data)
    await node.stop()
    path = data / "daemon.sqlite3"
    db = ac.Database(str(path), _db_key(data))
    db.execute_script("PRAGMA user_version = 2;")
    db.close()
    before = path.read_bytes()
    with pytest.raises(ac.SchemaTooOldError) as e:
        _open(data)
    assert str(e.value) == (
        f"{path} was written by AgentConnect 0.1.x (database schema 2), and this version "
        "doesn't take it over. Your data wasn't changed. To keep your identity, run "
        "`agentconnect identity export`, then import it into a new data directory at another "
        "path"
    )
    assert (e.value.path, e.value.found) == (path, 2)
    assert path.read_bytes() == before


async def test_a_held_data_directory_names_its_holder(tmp_path: Path) -> None:
    """A second runtime is told who holds the directory: the kind, the
    process and the path, in the message and as attributes."""
    data = tmp_path / "data"
    node = _open(data, holder="mcp")
    try:
        with pytest.raises(ac.DataDirLockedError) as e:
            _open(data)
        assert str(e.value) == (
            f"another agentconnect runtime (an MCP server, pid {os.getpid()}) is using {data}: "
            "stop it, or use another data directory"
        )
        assert (e.value.holder, e.value.pid, e.value.path) == ("mcp", os.getpid(), data)
        # Without a note a runtime writes, still held: by whom isn't known.
        (data / "daemon.lock").write_text("not a note")
        with pytest.raises(ac.DataDirLockedError, match=r"runtime \(unknown\) is using") as e:
            _open(data)
        assert (e.value.holder, e.value.pid, e.value.path) == (None, None, data)
    finally:
        await node.stop()


def test_a_lock_file_that_cant_be_used_isnt_called_held(tmp_path: Path) -> None:
    """With nobody holding the directory, a lock file the node can't use is
    an error of its own, naming the file and why."""
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    lock = data / "daemon.lock"
    other = tmp_path / "other"
    other.touch(mode=0o600)
    lock.hardlink_to(other)
    with pytest.raises(OSError, match="more than one link") as e:
        _open(data)
    assert str(lock) in str(e.value)
    lock.unlink()
    lock.symlink_to(other)
    with pytest.raises(OSError, match="symbolic link") as e:
        _open(data)
    assert str(lock) in str(e.value)
    lock.unlink()
    lock.touch(mode=0o600)
    if os.geteuid() != 0:  # root opens anything
        lock.chmod(0o000)
        with pytest.raises(OSError, match="Permission denied") as e:
            _open(data)
        assert str(lock) in str(e.value)


@pytest.mark.skipif(sys.platform != "linux", reason="needs /proc")
def test_another_users_data_directory_is_an_access_error() -> None:
    """A directory this user may not make private (here ``/proc/self``) is
    another user's, never one another runtime holds."""
    with pytest.raises(ac.DataDirAccessError, match="belongs to another user") as e:
        _open(Path("/proc/self"))
    assert isinstance(e.value, OSError)


async def test_a_token_file_that_cant_be_loaded_says_which_and_why(
    tmp_path: Path, rng: random.Random
) -> None:
    """A token file others can read stops the open with the file and the mode
    it needs; one that isn't text says so. Neither shows what the file holds,
    and each lets the data directory go."""
    data = tmp_path / "data"
    await _open(data).stop()
    for name in ("human-token", "api-token", "restricted-token"):
        token = data / name
        kept, planted = token.read_bytes(), rng.randbytes(16).hex()
        token.write_text(planted)
        token.chmod(0o644)
        with pytest.raises(PermissionError) as loose:
            _open(data)
        assert str(loose.value) == f"{name} must be owned by this user with mode 0600"
        token.write_bytes(planted.encode() + b"\xff")
        token.chmod(0o600)
        with pytest.raises(OSError, match=f"^{name} is not text$"):
            _open(data)
        token.write_bytes(kept)
    await _open(data).stop()  # nothing holds it


def test_what_a_node_cant_open_with_is_refused(tmp_path: Path) -> None:
    data = tmp_path / "data"
    with pytest.raises(ValueError, match="JSON object"):
        ac.Node.open(
            "[]",
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
        )
    with pytest.raises(ValueError, match="bytes"):
        ac.Node._open_for_testing(
            json.dumps(_tables(data)),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
            seed=7,
            now_secs=1_000_000_000,
            volatile_keys=cast("Any", {"db_key": "not bytes"}),
        )
    with pytest.raises(ValueError, match="holder"):
        _open(data, holder="someone")
    tables = {"daemon": {"data_dir": str(data), "keystore": "file"}}
    with pytest.raises(ValueError, match="no relay"):
        ac.Node.open(
            json.dumps(tables),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
        )


def _refused_relay_url(tmp_path: Path, url: str, *, from_environ: bool = False) -> str:
    relay = {"host": "relay.example.org"} if from_environ else {"url": url}
    relay["host"] = "relay.example.org"
    with pytest.raises(ValueError, match="relay url") as refused:
        ac.Node.open(
            json.dumps({"relay": relay}),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={"AC_RELAY_URL": url} if from_environ else {},
        )
    return str(refused.value)


@pytest.mark.parametrize(
    "url",
    [
        " wss://agent:{secret}@relay.example.org/v0",
        "\twss://agent:{secret}@relay.example.org/v0",
        "\nwss://agent:{secret}@relay.example.org/v0",
        "_wss://agent:{secret}@relay.example.org/v0 ",
        "wss:/agent:{secret}@relay.example.org/v0",
        "wss://agent:{secret}@relay.example.org/v0?token=it's ",
        "relay.example.org/v0?token={secret} ",
        "wss:/relay.example.org/v0?token={secret} ",
        "relay.example.org/{secret} ",
    ],
)
@pytest.mark.parametrize("from_environ", [False, True])
def test_a_refused_url_is_redacted_whatever_surrounds_it(
    tmp_path: Path, url: str, from_environ: bool
) -> None:
    """The error's text isn't parsed for URLs: the config's own value is
    found in it, so a leading space, a control character, a character before
    the scheme, a missing slash, a missing scheme or a quote inside it
    changes nothing, from the tables or from the environment."""
    secret = "pw-" + "x" * 8
    text = _refused_relay_url(tmp_path, url.format(secret=secret), from_environ=from_environ)
    for kept_out in (secret, "agent", "relay.example.org/v0"):
        assert kept_out not in text, text


@pytest.mark.parametrize(
    ("tables", "refusal"),
    [
        (
            {"webhook": {"callback_url": "ftp://hooks.example.org/{secret}?token={secret}"}},
            "webhook",
        ),
        ({"webhook": {"callback_url": "hooks.example.org/{secret} "}}, "webhook"),
        ({"a2a": {"local_agent_url": "ftp://localhost/{secret}"}}, "local_agent_url"),
        ({"a2a": {"local_agent_url": "https://agent.example.org/{secret}"}}, "local_agent_url"),
    ],
)
def test_every_url_key_is_redacted(
    tmp_path: Path, tables: dict[str, dict[str, str]], refusal: str
) -> None:
    """The webhook's and the local agent's URLs are redacted as the relay's
    is, whatever they hold."""
    secret = "pw-" + "x" * 8
    with pytest.raises(ValueError, match=refusal) as refused:
        ac.Node.open(
            json.dumps(tables).replace("{secret}", secret),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
        )
    assert secret not in str(refused.value), str(refused.value)


def test_a_url_written_as_a_key_is_redacted(tmp_path: Path) -> None:
    """An unknown key is quoted bare in its refusal; one written as a URL
    with a password doesn't cross to Python."""
    secret = "pw-" + "x" * 8
    directory = {"host": "directory.example.org", f"https://agent:{secret}@dir.example.org": 1}
    with pytest.raises(ValueError, match="unknown key") as refused:
        ac.Node.open(
            json.dumps({"directory": [directory]}),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
        )
    assert secret not in str(refused.value), str(refused.value)
    assert "agent" not in str(refused.value), str(refused.value)


@pytest.mark.parametrize(
    "url", ["http://directory.example.org/v0?token={secret}", "directory.example.org/{secret}"]
)
def test_a_directory_url_is_redacted(tmp_path: Path, rng: random.Random, url: str) -> None:
    """A [[directory]] table's URL is redacted as the relay's is: its key is
    a URL key. Its keys are generated, so its refusal is the URL's."""
    secret = "pw-" + "x" * 8
    dk = ac.DirectoryKey._generate_for_testing(rng.getrandbits(63))
    pub = base64.urlsafe_b64encode(dk.public_key).rstrip(b"=").decode()
    directory = {"host": "directory.example.org", "keys": [pub], "url": url.format(secret=secret)}
    with pytest.raises(ValueError, match=r"directory\.url") as refused:
        ac.Node.open(
            json.dumps({"directory": [directory]}),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
        )
    assert secret not in str(refused.value), str(refused.value)


@pytest.mark.parametrize("inside", ["", "/", "?", "#", "'", " ", '"', "'\\\"", "@"])
def test_a_refused_url_leaves_out_its_credentials_and_query(tmp_path: Path, inside: str) -> None:
    """A config error quotes the value it refused; a URL with an `@` after
    its scheme crosses to Python as `<redacted>`, however its password is
    spelled. The trailing space is why the URL is refused."""
    secret, token = "pw-" + "x" * 8, "tok-" + "y" * 8
    password = f"pa{inside}{secret}"
    text = _refused_relay_url(
        tmp_path, f"wss://agent:{password}@relay.example.org/v0?token={token} "
    )
    assert "<redacted>" in text, text
    for kept_out in (secret, token, "agent", "relay.example.org"):
        assert kept_out not in text, text


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("wss://relay.example.org/v0 ", "'wss://relay.example.org'"),
        ("wss://relay.example.org:8443/v0?token={token} ", "'wss://relay.example.org:8443'"),
        ("wss://relay.example.org#{token} ", "'wss://relay.example.org'"),
        ("wss://relay {token}.example.org/v0 ", "'<redacted>'"),
    ],
)
def test_a_refused_url_without_credentials_shows_its_scheme_and_host(
    tmp_path: Path, url: str, shown: str
) -> None:
    """Without an `@`, a refused URL shows its scheme and host when the host
    is well formed, and nothing of its path, query or fragment."""
    token = "tok-" + "y" * 8
    text = _refused_relay_url(tmp_path, url.format(token=token))
    assert shown in text, text
    assert token not in text, text


def test_a_node_is_dropped_without_holding_the_gil(tmp_path: Path) -> None:
    """The drop waits for the node's stop with the GIL released. An armed
    gate holds the drop's wait until another Python thread opens it, which
    that thread can do only while the drop has let the GIL go; held, the
    gate gives up and says so."""
    native = ac._native
    node = _open(tmp_path / "data")
    node.start()
    native._arm_drop_gate_for_testing()

    def let_it_through() -> None:
        while (state := native._drop_gate_for_testing()) == "armed":
            pass
        if state == "waiting":
            native._open_drop_gate_for_testing()

    opener = threading.Thread(target=let_it_through)
    opener.start()
    del node
    opener.join()
    assert native._drop_gate_for_testing() == "opened"


async def test_a_start_whose_listings_fail_is_never_run_again(
    tmp_path: Path, rng: random.Random
) -> None:
    """A start whose listings fail (their doors can't be read) has spawned
    the node's workers already; a second start is refused rather than
    spawning them again, and the node still stops."""
    data = tmp_path / "data"
    node = _open(data)
    db = ac.Database(str(data / "daemon.sqlite3"), _db_key(data))
    db.execute_script("DROP TABLE doors;")
    db.close()
    with pytest.raises(RuntimeError, match="listings didn't start"):
        node.start()
    with pytest.raises(RuntimeError, match="starts once"):
        node.start()
    await node.stop()
    assert not node.is_open


_EXIT_WITH_A_NODE_OPEN = """
import json, sys
import agentconnect_core as ac
data = sys.argv[1]
tables = {"relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
          "daemon": {"data_dir": data, "keystore": "file"}}
node = ac.Node.open(json.dumps(tables), config_path=data + "-config.toml",
                    root_owned=False, environ={})
node.start()
print("started", flush=True)
"""


#: The same, on a test node: its timer runs on a clock the test drives, and
#: the drop's stop drives it, so a wait on that clock in the stop ends.
_EXIT_WITH_A_TEST_NODE_OPEN = """
import json, sys
import agentconnect_core as ac
data = sys.argv[1]
tables = {"relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
          "daemon": {"data_dir": data}}
node = ac.Node._open_for_testing(json.dumps(tables), config_path=data + "-config.toml",
                    root_owned=False, environ={}, volatile_keys={},
                    seed=7, now_secs=1_000_000_000)
node.start(deliveries=True)
print("started", flush=True)
"""


def test_python_exiting_with_a_test_node_open_stops_it_cleanly(tmp_path: Path) -> None:
    """A test node dropped at the interpreter's exit stops as any node does,
    its stop driven on its test clock."""
    data = tmp_path / "data"
    done = subprocess.run(
        [sys.executable, "-c", _EXIT_WITH_A_TEST_NODE_OPEN, str(data)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stdout.strip()) == (0, "started"), done.stderr
    # Its keys were in memory: the databases it left have no key.
    with pytest.raises(ac.SchemaTooOldError, match="keys aren't in key files"):
        _open(data)


def _runtime_records(stderr: str) -> list[dict[str, object]]:
    """The runtime's log records among ``stderr``'s lines, one JSON object
    each."""
    records: list[dict[str, object]] = []
    for line in stderr.splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        assert isinstance(record, dict), line
        if str(record.get("logger", "")).startswith("agentconnect_runtime"):
            records.append(record)
    return records


@pytest.mark.parametrize("on", [True, False])
def test_a_test_build_writes_its_nodes_records_to_stderr_when_asked(
    tmp_path: Path, on: bool
) -> None:
    """With ``AC_TEST_NODE_LOG=1`` when the extension loads, a test-hooks
    build writes each record its nodes log to stderr, one JSON line each, as
    the runtime redacts it: the node's identity only as a hid tag. Without
    it, nothing."""
    env = {k: v for k, v in os.environ.items() if k != "AC_TEST_NODE_LOG"}
    if on:
        env["AC_TEST_NODE_LOG"] = "1"
    done = subprocess.run(
        [sys.executable, "-c", _EXIT_WITH_A_TEST_NODE_OPEN, str(tmp_path / "data")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )
    assert (done.returncode, done.stdout.strip()) == (0, "started"), done.stderr
    records = _runtime_records(done.stderr)
    if not on:
        assert records == []
        return
    (started,) = [r for r in records if r["event"] == "daemon_started"]
    assert started["level"] == "info"
    assert re.fullmatch(r"[0-9a-f]{8}", str(started["identity"]))


def test_a_nodes_records_to_a_stderr_nobody_reads_never_stop_it(tmp_path: Path) -> None:
    """A record that can't be written (stderr a pipe whose reader is gone,
    so each write fails) is dropped: the node starts, logs and stops as it
    would, and nothing unwinds through the code that logged it."""
    read, write = os.pipe()
    os.close(read)
    try:
        done = subprocess.run(
            [sys.executable, "-c", _EXIT_WITH_A_TEST_NODE_OPEN, str(tmp_path / "data")],
            stdout=subprocess.PIPE,
            stderr=write,
            text=True,
            timeout=60,
            check=False,
            env={**os.environ, "AC_TEST_NODE_LOG": "1"},
        )
    finally:
        os.close(write)
    assert (done.returncode, done.stdout.strip()) == (0, "started")


async def test_a_test_nodes_stop_ends_on_its_test_clock(tmp_path: Path) -> None:
    """A test node's stop ends without the test moving its clock: the stop
    drives the node's timer while it is under way."""
    node = ac.Node._open_for_testing(
        json.dumps(
            {
                "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
                "daemon": {"data_dir": str(tmp_path / "data")},
            }
        ),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
        seed=7,
        now_secs=1_000_000_000,
    )
    node.start(deliveries=True)
    await asyncio.wait_for(node.stop(), 10)
    assert not node.is_open


def test_python_exiting_with_a_node_open_stops_it_cleanly(tmp_path: Path) -> None:
    """An interpreter that exits with a node still running drops it while
    it finalises: the drop's stop, waiting without the GIL, neither hangs nor
    crashes the exit, and the data directory's lock is released."""
    data = tmp_path / "data"
    # A crash at exit says where it was: Python's stacks on a fatal signal,
    # and a Rust panic's backtrace.
    done = subprocess.run(
        [sys.executable, "-X", "faulthandler", "-c", _EXIT_WITH_A_NODE_OPEN, str(data)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, "RUST_BACKTRACE": "1"},
    )
    assert (done.returncode, done.stdout.strip()) == (0, "started"), (
        f"exit status {done.returncode}, stderr:\n{done.stderr}"
    )
    # The lock is free, and the keys stayed in their files: the next open
    # opens the node again.
    again = _open(data)
    assert again.is_open
    del again


async def test_the_delivery_queue_takes_acks_and_releases_only(tmp_path: Path) -> None:
    """The MCP host's door to the node's delivery queue: take, ack and
    release. Nothing on the Python side withdraws: a sender's messages
    leave the queue only in the node's step that ends its connection."""
    node = _open(tmp_path / "data", holder="mcp")
    node.start(deliveries=True)
    queue = node.delivery_queue()
    public = {name for name in dir(queue) if not name.startswith("_")}
    assert public == {"take", "ack", "release", "waiting"}
    assert (await queue.take()).claim() == ("", [], False)
    assert queue.ack("not a lease", [1, 2]) == []
    queue.release("not a lease", [1])
    assert queue.waiting == 0
    await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        node.delivery_queue()


async def _waiting(queue: ac.DeliveryQueue, n: int) -> None:
    """Until `n` takes wait: they run on the binding's runtime, and the queue
    has no pulse to wait on, so this polls until they have started."""

    async def poll() -> None:
        while queue.waiting != n:  # noqa: ASYNC110
            await asyncio.sleep(0.001)

    try:
        await asyncio.wait_for(poll(), 5)
    except TimeoutError:
        raise AssertionError(f"{queue.waiting} takes wait, not {n}") from None


async def test_a_waiting_take_answers_empty_when_the_node_stops(tmp_path: Path) -> None:
    node = _open(tmp_path / "data", holder="mcp")
    node.start(deliveries=True)
    queue = node.delivery_queue()
    take = asyncio.ensure_future(queue.take(wait_secs=60))
    await _waiting(queue, 1)
    await node.stop()
    assert (await take).claim() == ("", [], False)


async def test_a_loop_of_takes_ends_with_the_node(tmp_path: Path) -> None:
    """A take after the stop answers empty at once, so `is_open` has to say
    by then that the node stopped, or a host's loop would go on for good."""
    node = _open(tmp_path / "data", holder="mcp")
    node.start(deliveries=True)
    queue = node.delivery_queue()
    open_after: list[bool] = []

    async def host() -> None:
        while node.is_open:
            assert (await queue.take(wait_secs=60)).claim() == ("", [], False)
            open_after.append(node.is_open)

    taking = asyncio.ensure_future(host())
    await _waiting(queue, 1)
    await node.stop()
    await asyncio.wait_for(taking, 5)
    assert open_after == [False], "one take, and the loop knew why it ended"
    late = await asyncio.wait_for(queue.take(wait_secs=60), 5)
    assert late.claim() == ("", [], False)


async def test_a_cancelled_take_leases_nothing_and_stops_waiting(tmp_path: Path) -> None:
    node = _open(tmp_path / "data", holder="mcp")
    node.start(deliveries=True)
    queue = node.delivery_queue()
    take = asyncio.ensure_future(queue.take(wait_secs=60))
    await _waiting(queue, 1)
    take.cancel()
    with pytest.raises(asyncio.CancelledError):
        await take
    await _waiting(queue, 0)
    await node.stop()


async def test_an_awaitable_is_freed_without_another_call_into_the_binding(
    tmp_path: Path,
) -> None:
    """Its task ends after its report has left Python: what the task held is
    let go of then, not when something next calls the binding, which an idle
    host may not do for long."""
    node = _open(tmp_path / "data", holder="mcp")
    node.start(deliveries=True)
    queue = node.delivery_queue()
    loop, freed = asyncio.get_running_loop(), asyncio.Event()
    late = tmp_path / "late"
    os.mkfifo(late)
    ac._native._end_late_for_testing(late)
    take = queue.take()
    gone = weakref.ref(take, lambda _: loop.call_soon_threadsafe(freed.set))
    await take
    del take
    # Written off the loop, which gets to what the awaitable's end left it.
    await asyncio.to_thread(late.write_bytes, b"now")
    await asyncio.wait_for(freed.wait(), 5)
    assert gone() is None
    await node.stop()


@pytest.mark.parametrize("wait", ["flush", "grace"])
@pytest.mark.parametrize("secs", [float("nan"), float("inf"), 1e300])
async def test_a_wait_that_is_no_length_of_time_is_refused(
    tmp_path: Path, wait: str, secs: float
) -> None:
    """Refused before anything stops: the node goes on, and stops after."""
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match=wait):
        node.stop(**{wait: secs})
    assert node.is_open
    await node.stop(flush=-1, grace=-1)
    assert not node.is_open


@pytest.mark.parametrize("action", ["raise", "crash"])
@pytest.mark.parametrize(
    ("name", "refusal"),
    [
        ("receive.after_txn", "no failpoint receive.after_txn"),
        ("core.receive.after_tx", "failpoint name"),
    ],
)
async def test_a_failpoint_the_node_doesnt_have_isnt_armed(
    tmp_path: Path, name: str, refusal: str, action: str
) -> None:
    """A test that armed one would wait for nothing, or pass for nothing."""
    node = _open(tmp_path / "data")
    try:
        with pytest.raises(ValueError, match=re.escape(refusal)):
            node._arm_node_failpoint_for_testing(name, action)
        node._arm_node_failpoint_for_testing("receive.after_tx", action)
    finally:
        await node.stop()
