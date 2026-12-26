"""Provisioning a replica: the identity key from one data directory into a
fresh one, with a fresh instance (SPEC 9.4, ADR-005 Decision 5).

``agentconnect identity export`` and ``identity import`` are the only way
in. Both are human-only and CLI-only: no local API route, SDK call or MCP
tool reaches this module, because whoever holds the identity key can add
instances that every member accepts (SPEC 12).

- **Export** wraps ``IK``'s secret under a fresh random 32-byte key in the
  core (ChaCha20-Poly1305, AAD ``agentconnect/v0/identity-export``) and
  writes the file 0600, never over an existing one. The key is the export
  code: the CLI shows it once, and the human carries it apart from the file.
- **Import** opens the file with the code into a data directory that holds
  no identity, instance, database key or MLS store, and creates a fresh
  instance there: its own signing key and ``instance_id``, never the
  exporting instance's. A copied data directory has those, so it is refused:
  a copy is not a replica (two runtimes on one leaf break the group).

Both take the data directory's lock first, so they refuse to run while a
runtime (a daemon, an embedded agent, an MCP server) holds it, and nothing
starts on the directory meanwhile. An import cut between its two keystore
writes (the identity, then the instance) leaves a directory that holds that
identity and nothing else; importing the same export again finishes it.

The core decides where the keys are, as it does for every start of the data
directory. An import records its keystore there before it writes a key, so the
first start uses the same one. An export only reads.
File errors are :class:`ProvisionError` too, naming the path, so the CLI
reports them like any other refusal.

Nothing here logs. The secret is zeroized inside the core; in Python it
passes once as ``bytes`` into the keystore, and the code is a ``str``,
neither of which can be zeroized: they stay in the Python heap for the life
of the CLI's process.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Generator
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.config import Config
from agentconnect.keystore import DataDirLock, DataDirLockedError, KeystoreError

# What makes a data directory an instance already: its keys and databases.
STATE_KEYS = ("identity", "instance", "db_key")
STATE_FILES = ("mls.sqlite3", "daemon.sqlite3")
_PLACES = {"file": "its key files", "keyring": "the OS keyring"}
ISOLATION_HINT = (
    "in separate-OS-user mode, run `identity export` and `identity import` as the "
    "daemon's OS user (docs/isolation.md)"
)

EXPORT_WARNING = (
    "Whoever has both this file and the code holds the identity: every host you "
    "import it on can speak as this agent in every group. Carry the code apart "
    "from the file (not in the same message or folder), import it once, and "
    "delete the file when the import tells you to."
)


class ProvisionError(Exception):
    """A refused export or import: a machine-readable code and a message."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


@contextlib.contextmanager
def _os_errors(code: str, what: str) -> Generator[None]:
    """An ``OSError`` inside as ``ProvisionError(code)``, naming ``what``."""
    try:
        yield
    except OSError as e:
        msg = f"{what}: {e.strerror or e}"
        if isinstance(e, PermissionError):
            msg = f"{msg}; {ISOLATION_HINT}"
        raise ProvisionError(code, msg) from None


@contextlib.contextmanager
def _locked(data_dir: Path) -> Generator[None]:
    try:
        with _os_errors("data_dir_access", f"can't open the data directory {data_dir}"):
            lock = DataDirLock(data_dir, note=False)
    except DataDirLockedError as e:
        msg = f"{e}; provisioning works only on a stopped runtime's data directory"
        raise ProvisionError("runtime_running", msg) from None
    try:
        yield
    finally:
        lock.release()


def _write_new(path: Path, data: bytes) -> None:
    """Write ``data`` to a new file created 0600; never replace or follow a
    link to an existing one."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        msg = f"{path} exists: an export never replaces a file, choose another path"
        raise ProvisionError("exists", msg) from None
    except OSError as e:
        raise ProvisionError("cannot_write", f"can't write {path}: {e.strerror}") from None
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException as e:
        path.unlink(missing_ok=True)
        if isinstance(e, OSError):
            raise ProvisionError("cannot_write", f"can't write {path}: {e.strerror}") from None
        raise


@contextlib.contextmanager
def _keystore_errors() -> Generator[None]:
    """The core's keystore failure as :class:`KeystoreError`."""
    try:
        yield
    except RuntimeError as e:
        raise KeystoreError(str(e).removeprefix("keystore: ")) from None


def _open_keys(config: Config) -> ac.IdentityKeys:
    return ac.IdentityKeys(config.keystore, config.data_dir)


def export_identity(config: Config, out: Path) -> dict[str, Any]:
    """Wrap this data directory's identity into ``out``: the file's path,
    the identity, its fingerprint and the code (to show once). Nothing in
    the data directory changes."""
    none = ProvisionError("no_identity", f"{config.data_dir} has no identity to export")
    with _os_errors("data_dir_access", f"can't open the data directory {config.data_dir}"):
        try:
            config.data_dir.stat()
        except FileNotFoundError:
            raise none from None  # the lock would make the directory
    with _locked(config.data_dir):
        with _keystore_errors():
            store = _open_keys(config)
            secret = store.identity()
            # An identity beside databases it has no key for isn't theirs:
            # a start that couldn't reach the real keys made it.
            if store.db_key_is_missing():
                msg = (
                    f"the database key of {config.data_dir} isn't in "
                    f"{_PLACES[store.kind]}, so its identity isn't there either: export it "
                    "in a session that reaches the OS keyring it is in, or with the "
                    "version of agentconnect that made the directory"
                )
                raise ProvisionError("no_identity", msg)
        if secret is None:
            raise none
        identity = ac.Identity.from_secret_bytes(secret)
        file, code = ac.wrap_identity_export(identity)
        _write_new(out, file)
    return {
        "file": str(out),
        "identity": identity.id,
        "fingerprint": identity.fingerprint,
        "code": code,
        "warning": EXPORT_WARNING,
    }


def read_export(path: Path) -> bytes:
    """An export file's bytes (at most the core's limit)."""
    try:
        with path.open("rb") as f:
            data = f.read(ac.MAX_IDENTITY_EXPORT_LEN + 1)
    except OSError as e:
        msg = f"can't read {path}: {e.strerror}"
        raise ProvisionError("bad_export", msg) from None
    if len(data) > ac.MAX_IDENTITY_EXPORT_LEN:
        raise ProvisionError("bad_export", f"{path} is not an identity export (too large)")
    return data


def export_identity_id(data: bytes) -> str:
    """The identity an export file names, read without its code."""
    try:
        return ac.identity_export_identity(data)
    except ac.AgentConnectError as e:
        raise _open_error(e) from None


def _open_error(e: ac.AgentConnectError) -> ProvisionError:
    kind = getattr(e, "kind", None)
    if kind == "authentication":
        msg = "the code does not open this file: check the code, or export again"
        return ProvisionError("bad_code", msg)
    if kind == "unsupported_version":
        msg = (
            "the file is from another identity export format version: export it "
            "again with this version of agentconnect"
        )
        return ProvisionError("unsupported_version", msg)
    if "export code" in str(e):
        msg = "the code is not an export code: give the 43 characters export printed"
        return ProvisionError("bad_code", msg)
    msg = "the file is not an identity export, or it is damaged (cut short?)"
    return ProvisionError("bad_export", msg)


def _not_empty(config: Config, found: list[str]) -> ProvisionError:
    msg = (
        f"{config.data_dir} already holds an instance ({', '.join(found)}): import "
        "only into a new, empty data directory (a copied one is not a replica)"
    )
    return ProvisionError("not_empty", msg)


def _check_fresh(config: Config) -> tuple[ac.IdentityKeys, bytes | None]:
    """Refuse a data directory that is an instance already, or a copy of one.
    One that holds an identity and nothing else is what an import cut
    between its writes leaves: its secret is returned with the keys, for the
    caller to resume only an import of that same identity."""
    databases = [name for name in STATE_FILES if (config.data_dir / name).exists()]
    if databases:
        raise _not_empty(config, databases)
    store = _open_keys(config)
    found = [name for name in STATE_KEYS if store.holds(name)]
    keys = config.data_dir / "keys"
    # A dot file is a temporary of a write that was cut (keystore.write_private).
    other_keys = keys.is_dir() and any(
        p.name != "identity" and not p.name.startswith(".") for p in keys.iterdir()
    )
    if other_keys and found in ([], ["identity"]):
        found.append("keys/")
    if found == ["identity"]:
        return store, store.identity()
    if found:
        raise _not_empty(config, found)
    return store, None


def import_identity(config: Config, data: bytes, code: str) -> dict[str, Any]:
    """Open an export into this fresh data directory and create a new
    instance for it: the identity, its fingerprint, the new ``instance_id``
    and its device key, which a replica invite is pinned to. A directory that
    holds the same identity and nothing else (an import cut before its second
    write) is finished."""
    with _locked(config.data_dir):
        with (
            _os_errors("data_dir_access", f"can't read the keys in {config.data_dir}"),
            _keystore_errors(),
        ):
            store, resumed = _check_fresh(config)
        try:
            identity = ac.unwrap_identity_export(data, code)
        except ac.AgentConnectError as e:
            raise _open_error(e) from None
        if resumed is not None and resumed != identity.secret_bytes():
            raise _not_empty(config, ["identity"])
        instance = identity.create_instance()
        try:
            with _keystore_errors():
                if resumed is None:
                    store.put("identity", identity.secret_bytes())
                store.put("instance", instance.to_secret_bytes())
        except KeystoreError as e:
            msg = f"can't write the keys of {config.data_dir}: {e}"
            if store.kind == "keyring":
                msg += (
                    ". Unlock the keyring and import again, or import into another new data "
                    'directory with keystore = "file" under [daemon] in the config file: this '
                    "one keeps to the keyring"
                )
            raise ProvisionError("cannot_write", msg) from None
    return {
        "identity": identity.id,
        "fingerprint": identity.fingerprint,
        "instance_id": instance.instance_id_hex,
        "device_key": instance.device_key,
        "data_dir": str(config.data_dir),
    }
