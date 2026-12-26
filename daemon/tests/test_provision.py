"""Provisioning a replica (agentconnect.provision, `identity export` and
`identity import`): the export file and its code, the refusals, and that a
replica always gets a fresh instance. The harness runs the whole path on
the real relay (harness/tests/test_replica_provisioning.py)."""

from __future__ import annotations

import base64
import json
import logging
import os
import random
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import agentconnect_core as ac
from agentconnect import provision
from agentconnect.cli import app
from agentconnect.cli_json import SCHEMAS
from agentconnect.config import Config
from agentconnect.keystore import DataDirLock, FileKeystore, KeystoreError
from agentconnect.provision import ProvisionError
from agentconnect.runtime import Runtime, SchemaTooOldError
from agentconnect.shapes import conforms

runner = CliRunner()


def config(data_dir: Path) -> Config:
    return Config(relay_url="", relay_host="", data_dir=data_dir, keystore="file")


def keys(data_dir: Path) -> FileKeystore:
    return FileKeystore(data_dir / "keys")


@pytest.fixture
def source(tmp_path: Path, rng: random.Random) -> Config:
    """A stopped instance's data directory: an identity and an instance."""
    cfg = config(tmp_path / "source")
    identity = ac.Identity._generate_for_testing(rng.getrandbits(63))
    store = keys(cfg.data_dir)
    store.put("identity", identity.secret_bytes())
    instance = identity._create_instance_for_testing(seed=rng.getrandbits(63))
    store.put("instance", instance.to_secret_bytes())
    return cfg


def exported(source: Config, tmp_path: Path) -> tuple[bytes, dict[str, Any]]:
    out = tmp_path / "id.export"
    made = provision.export_identity(source, out)
    return out.read_bytes(), made


def refusal(call: Any) -> str:
    with pytest.raises(ProvisionError) as e:
        call()
    return e.value.code


def test_an_export_imports_as_the_same_identity_with_a_fresh_instance(
    source: Config, tmp_path: Path
) -> None:
    data, made = exported(source, tmp_path)
    original = ac.Identity.from_secret_bytes(keys(source.data_dir).get("identity") or b"")
    assert (made["identity"], made["fingerprint"]) == (original.id, original.fingerprint)
    assert provision.export_identity_id(data) == original.id
    target = config(tmp_path / "replica")
    imported = provision.import_identity(target, data, made["code"])
    assert imported["identity"] == original.id
    store = keys(target.data_dir)
    assert store.get("identity") == original.secret_bytes()
    instance = ac.Instance.from_secret_bytes(store.get("instance") or b"")
    theirs = ac.Instance.from_secret_bytes(keys(source.data_dir).get("instance") or b"")
    assert instance.identity == original.id
    assert instance.instance_id_hex == imported["instance_id"]
    assert instance.instance_id_hex != theirs.instance_id_hex
    key = base64.urlsafe_b64encode(instance.public_key).decode().rstrip("=")
    assert imported["device_key"] == instance.device_key == f"device:v0:{key}"
    assert instance.public_key != theirs.public_key
    assert store.get("db_key") is None  # the runtime makes its own on first start


def test_the_export_is_written_private_and_never_over_a_file(
    source: Config, tmp_path: Path
) -> None:
    old = os.umask(0o000)  # the file is 0600 whatever the umask allows
    try:
        data, made = exported(source, tmp_path)
    finally:
        os.umask(old)
    out = tmp_path / "id.export"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert made["code"] not in data.decode()
    assert base64.urlsafe_b64decode(made["code"] + "=") not in data
    assert set(json.loads(data)) == {"v", "identity", "wrapped"}
    assert refusal(lambda: provision.export_identity(source, out)) == "exists"
    assert out.read_bytes() == data
    link = tmp_path / "link.export"
    link.symlink_to(tmp_path / "elsewhere")
    assert refusal(lambda: provision.export_identity(source, link)) == "exists"
    assert not (tmp_path / "elsewhere").exists()


def test_two_exports_share_no_code(source: Config, tmp_path: Path) -> None:
    first = provision.export_identity(source, tmp_path / "a")
    second = provision.export_identity(source, tmp_path / "b")
    assert first["code"] != second["code"]
    assert (tmp_path / "a").read_bytes() != (tmp_path / "b").read_bytes()


def test_nothing_is_exported_or_imported_while_a_runtime_holds_the_directory(
    source: Config, tmp_path: Path
) -> None:
    lock = DataDirLock(source.data_dir, "daemon")
    try:
        assert refusal(lambda: provision.export_identity(source, tmp_path / "x")) == (
            "runtime_running"
        )
    finally:
        lock.release()
    assert not (tmp_path / "x").exists()
    data, made = exported(source, tmp_path)
    target = config(tmp_path / "replica")
    lock = DataDirLock(target.data_dir, "mcp")
    try:
        assert refusal(lambda: provision.import_identity(target, data, made["code"])) == (
            "runtime_running"
        )
    finally:
        lock.release()
    assert keys(target.data_dir).get("identity") is None


def test_the_last_runtimes_lock_note_is_kept(source: Config, tmp_path: Path) -> None:
    DataDirLock(source.data_dir, "daemon").release()
    note = (source.data_dir / "daemon.lock").read_bytes()
    exported(source, tmp_path)
    assert (source.data_dir / "daemon.lock").read_bytes() == note
    assert DataDirLock.probe(source.data_dir) == (False, "daemon")


def test_a_directory_without_an_identity_has_nothing_to_export(tmp_path: Path) -> None:
    empty = config(tmp_path / "empty")
    assert refusal(lambda: provision.export_identity(empty, tmp_path / "x")) == "no_identity"
    assert not (tmp_path / "x").exists()


@pytest.mark.parametrize(
    "state", ["identity", "instance", "db_key", "mls.sqlite3", "daemon.sqlite3", "keys/"]
)
def test_an_import_refuses_a_directory_that_holds_an_instance(
    source: Config, tmp_path: Path, state: str
) -> None:
    data, made = exported(source, tmp_path)
    target = config(tmp_path / "replica")
    if state in provision.STATE_KEYS:
        keys(target.data_dir).put(state, os.urandom(32))
    elif state == "keys/":
        keys(target.data_dir).put("invite/abc", os.urandom(32))
    else:
        target.data_dir.mkdir(parents=True)
        (target.data_dir / state).touch()
    assert refusal(lambda: provision.import_identity(target, data, made["code"])) == "not_empty"
    if state != "identity":
        assert keys(target.data_dir).get("identity") is None


def test_an_import_refuses_the_exporting_directory_itself(source: Config, tmp_path: Path) -> None:
    data, made = exported(source, tmp_path)
    before = keys(source.data_dir).get("instance")
    assert refusal(lambda: provision.import_identity(source, data, made["code"])) == "not_empty"
    assert keys(source.data_dir).get("instance") == before


def _with(data: bytes, **fields: Any) -> bytes:
    v = json.loads(data)
    v.update(fields)
    return json.dumps(v, sort_keys=True, separators=(",", ":")).encode()


def _flip_last(data: bytes) -> bytes:
    v = json.loads(data)
    raw = bytearray(base64.urlsafe_b64decode(v["wrapped"] + "=" * (-len(v["wrapped"]) % 4)))
    raw[-1] ^= 1
    return _with(data, wrapped=base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode())


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("wrong code", "bad_code"),
        ("malformed code", "bad_code"),
        ("tampered", "bad_code"),
        ("another identity named", "bad_code"),
        ("truncated", "bad_export"),
        ("format version 1", "unsupported_version"),
        ("not an export", "bad_export"),
    ],
)
def test_a_bad_code_or_file_imports_nothing(
    source: Config, tmp_path: Path, rng: random.Random, case: str, expected: str
) -> None:
    data, made = exported(source, tmp_path)
    code = made["code"]
    other = ac.Identity._generate_for_testing(rng.getrandbits(63))
    if case == "wrong code":
        code = provision.export_identity(source, tmp_path / "again")["code"]
    elif case == "malformed code":
        code = code[:-1]
    elif case == "tampered":
        data = _flip_last(data)
    elif case == "another identity named":
        data = _with(data, identity=other.id)
    elif case == "truncated":
        data = data[: len(data) // 2]
    elif case == "format version 1":
        data = _with(data, v=1)
    else:
        data = b'{"hello": "world"}'
    target = config(tmp_path / "replica")
    assert refusal(lambda: provision.import_identity(target, data, code)) == expected
    store = keys(target.data_dir)
    assert store.get("identity") is None
    assert store.get("instance") is None


def test_an_export_file_is_read_up_to_the_limit(tmp_path: Path) -> None:
    big = tmp_path / "big"
    big.write_bytes(b" " * (ac.MAX_IDENTITY_EXPORT_LEN + 1))
    assert refusal(lambda: provision.read_export(big)) == "bad_export"
    assert refusal(lambda: provision.read_export(tmp_path / "missing")) == "bad_export"


async def test_an_identity_leaves_a_directory_that_an_older_release_wrote(
    tmp_path: Path,
) -> None:
    """A start on it is refused and names this way out: the export must work
    there, change neither database, and import into a new directory."""
    old = Config(
        relay_url="wss://relay.invalid", relay_host="", data_dir=tmp_path / "old", keystore="file"
    )
    await Runtime(old).stop()  # makes the databases; it never connects
    db = ac.Database(str(old.data_dir / "daemon.sqlite3"), keys(old.data_dir).get("db_key") or b"")
    db.execute_script("PRAGMA user_version = 2;")
    db.close()
    (old.data_dir / "keystore-kind").unlink()  # 0.1.x kept no such record

    def files() -> dict[str, bytes]:
        found = (p for p in old.data_dir.rglob("*") if p.is_file())
        return {str(p.relative_to(old.data_dir)): p.read_bytes() for p in found}

    before = files()
    with pytest.raises(SchemaTooOldError, match="Your data wasn't changed"):
        Runtime(old)
    out = tmp_path / "id.export"
    made = provision.export_identity(old, out)
    new = old.with_overrides(data_dir=tmp_path / "new")
    imported = provision.import_identity(new, provision.read_export(out), made["code"])
    assert imported["identity"] == made["identity"]
    await Runtime(new).stop()  # the new directory opens
    # The lock's note names its last holder; nothing else changed or appeared.
    after = files()
    del after["daemon.lock"], before["daemon.lock"]
    assert after == before


async def test_an_old_directory_without_its_keys_gives_no_new_identity_to_export(
    tmp_path: Path,
) -> None:
    """Its keys in a keyring this session can't reach: neither the refused
    start nor the export makes an identity up."""
    old = Config(
        relay_url="wss://relay.invalid", relay_host="", data_dir=tmp_path / "old", keystore="file"
    )
    await Runtime(old).stop()  # makes the databases; it never connects
    (old.data_dir / "keystore-kind").unlink()
    (old.data_dir / "keys").rename(tmp_path / "keyring")
    with pytest.raises(SchemaTooOldError, match="aren't in key files") as e:
        Runtime(old)
    assert e.value.found is None
    out = tmp_path / "id.export"
    assert refusal(lambda: provision.export_identity(old, out)) == "no_identity"
    assert not out.exists()


# -- the CLI ---------------------------------------------------------------------------


def write_config(data_dir: Path) -> Path:
    path = data_dir.parent / f"{data_dir.name}.toml"
    path.write_text(f'[daemon]\ndata_dir = "{data_dir}"\nkeystore = "file"\n', encoding="utf-8")
    return path


def run(cfg: Path, *args: str, input: str | None = None) -> Any:
    return runner.invoke(app, [*args, "--config", str(cfg)], input=input)


def test_the_cli_shows_the_code_once_and_imports_with_a_prompt(
    source: Config, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    out = tmp_path / "id.export"
    result = run(write_config(source.data_dir), "identity", "export", "--out", str(out))
    assert result.exit_code == 0, result.output
    data = out.read_bytes()
    code = next(line.strip() for line in result.stdout.splitlines() if len(line.strip()) == 43)
    assert result.stdout.count(code) == 1
    assert "apart from the file" in result.stdout
    assert ac.unwrap_identity_export(data, code).id == provision.export_identity_id(data)

    target = tmp_path / "replica"
    result = run(write_config(target), "identity", "import", str(out), input=f"{code}\n")
    assert result.exit_code == 0, result.output
    assert code not in result.output  # the prompt doesn't echo it
    # What to do next, with another instance running and without one.
    assert "invite create --group <group> --replica" in result.stdout
    assert "If this is your only instance" in result.stdout
    assert "ask for a new invite to each group" in result.stdout
    # The file goes only once the first start shows the same identity.
    assert f"Delete {out} once `agentconnect status` shows this fingerprint" in result.stdout
    assert keys(target).get("identity") == keys(source.data_dir).get("identity")
    assert code not in caplog.text


def test_the_cli_json_shapes_and_exit_codes(
    source: Config, tmp_path: Path, rng: random.Random
) -> None:
    out = tmp_path / "id.export"
    src = write_config(source.data_dir)
    result = run(src, "identity", "export", "--out", str(out), "--json")
    assert result.exit_code == 0
    made = json.loads(result.stdout)
    assert conforms(made, SCHEMAS["identity export"])
    again = json.loads(run(src, "identity", "export", "--out", str(out), "--json").stdout)
    assert again["error"]["code"] == "exists"

    target = write_config(tmp_path / "replica")
    result = run(target, "identity", "import", str(out), "--json", input="")
    assert (result.exit_code, json.loads(result.stdout)["error"]["code"]) == (2, "needs_code")
    wrong = base64.urlsafe_b64encode(rng.randbytes(32)).rstrip(b"=").decode()
    result = run(target, "identity", "import", str(out), "--code", wrong, "--json")
    assert (result.exit_code, json.loads(result.stdout)["error"]["code"]) == (1, "bad_code")
    # --json reads the code from stdin, so it stays off the command line.
    result = run(target, "identity", "import", str(out), "--json", input=f"{made['code']}\n")
    assert result.exit_code == 0, result.output
    imported = json.loads(result.stdout)
    assert made["code"] not in result.output
    assert conforms(imported, SCHEMAS["identity import"])
    result = run(target, "identity", "import", str(out), "--code", made["code"], "--json")
    assert (result.exit_code, json.loads(result.stdout)["error"]["code"]) == (2, "not_empty")


def test_a_failed_write_leaves_no_file(
    source: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(_fd: int, _data: Any) -> int:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(provision.os, "write", full)
    with pytest.raises(ProvisionError, match="No space") as e:
        provision.export_identity(source, tmp_path / "id.export")
    assert e.value.code == "cannot_write"
    assert not (tmp_path / "id.export").exists()


def test_a_failed_sync_leaves_no_file(
    source: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The export holds the identity's secret: it is synced before the export
    is reported, and one that could not be synced is removed, not left to be
    read half-written after a crash."""

    def full(_fd: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(provision.os, "fsync", full)
    with pytest.raises(ProvisionError, match="No space") as e:
        provision.export_identity(source, tmp_path / "id.export")
    assert e.value.code == "cannot_write"
    assert not (tmp_path / "id.export").exists()


def test_the_export_is_synced_once_it_is_fully_written(
    source: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sizes: list[int] = []

    def spy(fd: int) -> None:
        sizes.append(os.fstat(fd).st_size)

    monkeypatch.setattr(provision.os, "fsync", spy)
    out = tmp_path / "id.export"
    provision.export_identity(source, out)
    assert sizes == [len(out.read_bytes())]


def test_the_cli_refuses_a_file_that_is_no_export_before_asking(tmp_path: Path) -> None:
    junk = tmp_path / "junk"
    junk.write_bytes(b"not an export")
    result = run(write_config(tmp_path / "replica"), "identity", "import", str(junk))
    assert result.exit_code == 1
    assert "not an identity export" in result.output
    assert "Export code" not in result.output


def test_the_cli_reports_a_keystore_failure(
    source: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: Any) -> dict[str, Any]:
        msg = "keyring read failed"
        raise KeystoreError(msg)

    monkeypatch.setattr(provision, "export_identity", broken)
    result = run(write_config(source.data_dir), "identity", "export", "--out", "x", "--json")
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error"]["code"] == "keystore"


# -- review 55: a cut import, file errors ---------------------------------------------


class PowerCut(BaseException):
    """A crash between two keystore writes."""


def failing_writes(before_put: Callable[[str], None]) -> Callable[[Config], Any]:
    """``provision._open_keys`` with ``before_put`` called before each write."""

    class Keys:
        def __init__(self, config: Config) -> None:
            self._keys = ac.IdentityKeys(config.keystore, config.data_dir)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._keys, name)

        def put(self, name: str, secret: bytes) -> None:
            before_put(name)
            self._keys.put(name, secret)

    return Keys


def test_an_import_cut_between_its_writes_resumes_on_retry(
    source: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review 55 F3: a crash after `identity` and before `instance` leaves
    a directory that holds that identity and nothing else; the retry with the
    same export finishes the import instead of refusing it."""
    data, made = exported(source, tmp_path)
    target = config(tmp_path / "replica")

    def cut_before_instance(name: str) -> None:
        if name == "instance":
            raise PowerCut

    monkeypatch.setattr(provision, "_open_keys", failing_writes(cut_before_instance))
    with pytest.raises(PowerCut):
        provision.import_identity(target, data, made["code"])
    assert sorted(p.name for p in (target.data_dir / "keys").iterdir()) == ["identity"]
    # Recorded already, so the retry and every start use the same keystore.
    assert (target.data_dir / "keystore-kind").read_text() == "file\n"
    monkeypatch.undo()
    imported = provision.import_identity(target, data, made["code"])
    instance = ac.Instance.from_secret_bytes(keys(target.data_dir).get("instance") or b"")
    assert instance.instance_id_hex == imported["instance_id"]
    assert instance.identity == imported["identity"]
    # Done now: a third run refuses, the directory holds an instance.
    assert refusal(lambda: provision.import_identity(target, data, made["code"])) == "not_empty"


def test_a_cut_import_of_another_identity_or_with_more_state_is_not_resumed(
    source: Config, tmp_path: Path, rng: random.Random
) -> None:
    data, made = exported(source, tmp_path)
    other = config(tmp_path / "other")
    keys(other.data_dir).put(
        "identity", ac.Identity._generate_for_testing(rng.getrandbits(63)).secret_bytes()
    )
    assert refusal(lambda: provision.import_identity(other, data, made["code"])) == "not_empty"
    same = config(tmp_path / "same")
    keys(same.data_dir).put("identity", keys(source.data_dir).get("identity") or b"")
    keys(same.data_dir).put("invite/abc", os.urandom(32))
    assert refusal(lambda: provision.import_identity(same, data, made["code"])) == "not_empty"
    assert keys(same.data_dir).get("instance") is None


def no_traceback(result: Any) -> dict[str, Any]:
    """The JSON error of a command that failed cleanly."""
    assert isinstance(result.exception, SystemExit), result.exception
    assert result.exit_code != 0
    return dict(json.loads(result.stdout)["error"])


def test_an_out_path_in_a_missing_directory_is_a_clean_error(
    source: Config, tmp_path: Path
) -> None:
    out = tmp_path / "missing" / "id.export"
    result = run(write_config(source.data_dir), "identity", "export", "--out", str(out), "--json")
    error = no_traceback(result)
    assert (result.exit_code, error["code"]) == (1, "cannot_write")
    assert str(out) in error["message"]
    assert not out.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any directory")
@pytest.mark.parametrize("command", ["export", "import"])
def test_a_data_directory_this_user_cannot_open_is_a_clean_error(
    source: Config, tmp_path: Path, command: str
) -> None:
    """Review 55 F4, as when the human runs the command against the daemon
    user's data directory in separate-OS-user mode."""
    data, made = exported(source, tmp_path)
    (tmp_path / "file").write_bytes(data)
    closed = tmp_path / "closed"
    closed.mkdir(mode=0o000)
    cfg = tmp_path / "closed.toml"
    cfg.write_text(
        f'[daemon]\ndata_dir = "{closed / "data"}"\nkeystore = "file"\n', encoding="utf-8"
    )
    try:
        args = (
            ["export", "--out", str(tmp_path / "x")]
            if command == "export"
            else ["import", str(tmp_path / "file"), "--code", made["code"]]
        )
        result = run(cfg, "identity", *args, "--json")
    finally:
        closed.chmod(0o700)
    error = no_traceback(result)
    assert (result.exit_code, error["code"]) == (2, "data_dir_access")
    assert "daemon's OS user" in error["message"]


def test_a_keystore_write_that_fails_is_a_clean_error(
    source: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data, made = exported(source, tmp_path)
    (tmp_path / "file").write_bytes(data)

    def full(_name: str) -> None:
        msg = "keystore: No space left on device"
        raise RuntimeError(msg)

    monkeypatch.setattr(provision, "_open_keys", failing_writes(full))
    cfg = write_config(tmp_path / "replica")
    result = run(
        cfg, "identity", "import", str(tmp_path / "file"), "--code", made["code"], "--json"
    )
    error = no_traceback(result)
    assert (result.exit_code, error["code"]) == (1, "cannot_write")
    assert "No space" in error["message"]
    assert made["code"] not in result.output


# -- one keystore for the import, the export and every start --------------------------

_START = {
    "daemon": "from agentconnect.cli import app; app(['daemon', 'run', '--config', {config!r}])",
    "mcp": (
        "from agentconnect.cli import app; "
        "app(['mcp', '--data-dir', {data!r}, '--relay', 'ws://127.0.0.1:9'])"
    ),
    "sdk": (
        "import asyncio; from agentconnect_sdk import AgentConnect; "
        "asyncio.run(AgentConnect.embedded('bot', data_dir={data!r}, "
        "relay='ws://127.0.0.1:9').start())"
    ),
}


def without_a_keyring(code: str, tmp_path: Path, input: str = "") -> Any:
    """Run ``code`` in a session of its own that has no keyring service."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AC_")}
    env |= {"DBUS_SESSION_BUS_ADDRESS": f"unix:path={tmp_path / 'no-bus'}", "HOME": str(tmp_path)}
    # Else the CLI frames a traceback to the terminal's width, source and all.
    env["TYPER_STANDARD_TRACEBACK"] = "1"
    return subprocess.run(
        [sys.executable, "-c", code],
        input=input,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )


def refused_in_one_line(done: Any) -> None:
    """A start the keystore refused: what to do and exit 2, no traceback."""
    assert done.returncode == 2, done.stderr
    assert len(done.stderr.strip().splitlines()) == 1, done.stderr
    assert "refusing to start: keystore: " in done.stderr
    assert "Traceback" not in done.stderr
    assert not done.stdout


def tree(data_dir: Path) -> dict[str, bytes]:
    """The files of ``data_dir`` but the lock, whose note names its holder."""
    files = (p for p in data_dir.rglob("*") if p.is_file() and p.name != "daemon.lock")
    return {str(p.relative_to(data_dir)): p.read_bytes() for p in files}


def test_an_import_records_its_keystore(source: Config, tmp_path: Path) -> None:
    data, made = exported(source, tmp_path)
    target = config(tmp_path / "replica")
    provision.import_identity(target, data, made["code"])
    record = target.data_dir / "keystore-kind"
    assert (record.read_text(), record.stat().st_mode & 0o777) == ("file\n", 0o600)


def test_an_import_goes_into_a_directory_that_holds_only_the_record(
    source: Config, tmp_path: Path
) -> None:
    """What an import cut before its first key leaves: it still counts as new."""
    data, made = exported(source, tmp_path)
    target = Config(relay_url="", relay_host="", data_dir=tmp_path / "replica", keystore="file")
    target.data_dir.mkdir()
    record = target.data_dir / "keystore-kind"
    record.write_text("file\n")
    record.chmod(0o600)
    imported = provision.import_identity(target, data, made["code"])
    assert imported["identity"] == made["identity"]
    assert record.read_text() == "file\n"


def test_an_import_that_cant_write_to_the_keyring_says_what_to_do(
    source: Config, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The directory keeps to the keyring, so naming key files there is
    refused: the way out is the keyring unlocked, or another directory."""
    data, made = exported(source, tmp_path)

    class Locked:
        kind = "keyring"

        def holds(self, _name: str) -> bool:
            return False

        def put(self, _name: str, _secret: bytes) -> None:
            msg = "keystore: keyring: the keyring is locked or unavailable"
            raise RuntimeError(msg)

    monkeypatch.setattr(provision, "_open_keys", lambda _config: Locked())
    with pytest.raises(ProvisionError) as e:
        provision.import_identity(config(tmp_path / "replica"), data, made["code"])
    assert e.value.code == "cannot_write"
    assert "the keyring is locked or unavailable. Unlock the keyring" in e.value.message
    assert 'another new data directory with keystore = "file"' in e.value.message


def test_a_refused_import_records_no_keystore(source: Config, tmp_path: Path) -> None:
    data, _ = exported(source, tmp_path)
    target = config(tmp_path / "replica")
    assert refusal(lambda: provision.import_identity(target, data, "x" * 43)) == "bad_code"
    assert tree(target.data_dir) == {}
    assert not (target.data_dir / "keys").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux's keyring can be out of reach")
@pytest.mark.parametrize("start", ["daemon", "mcp", "sdk"])
def test_a_start_that_cant_reach_the_imports_keyring_makes_no_identity(
    tmp_path: Path, start: str
) -> None:
    """The import put the keys into the keyring; the start's session has none."""
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    record = data / "keystore-kind"
    record.write_text("keyring\n")
    record.chmod(0o600)
    path = tmp_path / "config.toml"
    path.write_text(
        f'[relay]\nurl = "ws://127.0.0.1:9"\n[daemon]\ndata_dir = "{data}"\n', encoding="utf-8"
    )
    done = without_a_keyring(_START[start].format(config=str(path), data=str(data)), tmp_path)
    if start == "sdk":
        assert done.returncode != 0
        assert "KeystoreError: keystore: this data directory" in done.stderr
    else:
        refused_in_one_line(done)
    assert "keeps its keys in the OS keyring" in done.stderr
    assert tree(data) == {"keystore-kind": b"keyring\n"}
    assert not (data / "keys").exists()


#: The commands that run the runtime, on a config file that names the key
#: files, so that no keyring is asked for on any system.
_RUN = {
    "daemon": "from agentconnect.cli import app; app(['daemon', 'run', '--config', {config!r}])",
    "mcp": "from agentconnect.cli import app; app(['mcp', '--config', {config!r}])",
}
#: Has the node's open fail with an error given.
_FAILING = """
import agentconnect_core as ac
from agentconnect import _node
def fail(*_args):
    raise {error}
_node._open_once = fail
"""


def key_files_config(tmp_path: Path, data: Path) -> str:
    path = tmp_path / "config.toml"
    path.write_text(
        f'[relay]\nurl = "ws://127.0.0.1:9"\n[daemon]\ndata_dir = "{data}"\nkeystore = "file"\n',
        encoding="utf-8",
    )
    return str(path)


@pytest.mark.parametrize("command", _RUN)
def test_an_unreadable_keystore_record_is_refused_in_one_line(tmp_path: Path, command: str) -> None:
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    record = data / "keystore-kind"
    record.write_text("nonsense")
    record.chmod(0o600)
    config = key_files_config(tmp_path, data)
    done = without_a_keyring(_RUN[command].format(config=config), tmp_path)
    refused_in_one_line(done)
    assert "this data directory's keystore record can't be read" in done.stderr
    assert "nonsense" not in done.stderr
    assert tree(data) == {"keystore-kind": b"nonsense"}


@pytest.mark.parametrize("command", _RUN)
def test_an_identity_in_both_keystores_is_refused_in_one_line(tmp_path: Path, command: str) -> None:
    """The node's refusal is given here, since a real one needs a keyring:
    `test_keyring_import.py` has it, where there is one."""
    said = "keystore: the OS keyring and the key files in keys/ each hold an identity"
    failing = _FAILING.format(error=f"ac.KeystoreError({said!r})")
    config = key_files_config(tmp_path, tmp_path / "data")
    done = without_a_keyring(failing + _RUN[command].format(config=config), tmp_path)
    refused_in_one_line(done)
    assert done.stderr.strip().endswith(said)


@pytest.mark.parametrize("command", _RUN)
def test_an_unexpected_error_at_the_start_still_shows_a_traceback(
    tmp_path: Path, command: str
) -> None:
    failing = _FAILING.format(error="RuntimeError('a database did not open')")
    config = key_files_config(tmp_path, tmp_path / "data")
    done = without_a_keyring(failing + _RUN[command].format(config=config), tmp_path)
    assert done.returncode == 1
    assert "Traceback" in done.stderr
    assert done.stderr.splitlines()[-1] == "RuntimeError: a database did not open"


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux's keyring can be out of reach")
@pytest.mark.parametrize("command", ["export", "import"])
def test_export_and_import_follow_the_recorded_keystore(
    source: Config, tmp_path: Path, command: str
) -> None:
    """Neither falls back to key files, where the export would take another
    identity and the import would make one the next start doesn't see."""
    file, made = exported(source, tmp_path)
    (tmp_path / "file").write_bytes(file)
    data = tmp_path / "data"
    keys(data).put("identity", keys(source.data_dir).get("identity") or b"")
    record = data / "keystore-kind"
    record.write_text("keyring\n")
    record.chmod(0o600)
    before = tree(data)
    path = tmp_path / "config.toml"
    path.write_text(f'[daemon]\ndata_dir = "{data}"\n', encoding="utf-8")
    out = tmp_path / "out"
    args = (
        ["export", "--out", str(out)] if command == "export" else ["import", str(tmp_path / "file")]
    )
    args = ["identity", *args, "--config", str(path), "--json"]
    code = f"from agentconnect.cli import app; app({args!r})"
    done = without_a_keyring(code, tmp_path, input=f"{made['code']}\n")
    error = json.loads(done.stdout)["error"]
    assert (done.returncode, error["code"]) == (1, "keystore")
    assert "keeps its keys in the OS keyring" in error["message"]
    assert tree(data) == before
    assert not out.exists()


def test_an_export_makes_nothing_in_the_data_directory(tmp_path: Path) -> None:
    missing = config(tmp_path / "missing")
    assert refusal(lambda: provision.export_identity(missing, tmp_path / "x")) == "no_identity"
    assert not missing.data_dir.exists()
    empty = config(tmp_path / "empty")
    empty.data_dir.mkdir()
    assert refusal(lambda: provision.export_identity(empty, tmp_path / "x")) == "no_identity"
    assert [p.name for p in empty.data_dir.iterdir()] == ["daemon.lock"]


def test_an_identity_beside_databases_without_their_key_isnt_exported(
    source: Config, tmp_path: Path
) -> None:
    """A start that couldn't reach the real keys made that identity: the
    export says so rather than save it."""
    (source.data_dir / "daemon.sqlite3").write_bytes(b"x")
    out = tmp_path / "id.export"
    with pytest.raises(ProvisionError, match="isn't in its key files") as e:
        provision.export_identity(source, out)
    assert e.value.code == "no_identity"
    assert not out.exists()
    keys(source.data_dir).put("db_key", os.urandom(32))
    provision.export_identity(source, out)
