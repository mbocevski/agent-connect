"""Secrets at rest: the OS keyring when available, else 0600 key files.

The keystore holds the identity key, the instance key, the DB key and
invite secrets. Values never appear in logs, ``repr`` or error messages.

Files and directories the daemon creates are private: directories 0700,
files 0600 (see :func:`private_dir` and :func:`write_private`).
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Protocol, override

import keyring
import keyring.backend
import keyring.errors

SERVICE = "agentconnect"
_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,40}(/[A-Za-z0-9_-]{1,64})?$")


class KeystoreError(RuntimeError):
    """The keystore could not read or write a secret."""


class KeystoreNameError(KeystoreError):
    """A secret name the keystore refuses (not the store's state, the name's)."""


def private_dir(path: Path) -> Path:
    """Create ``path`` (and parents) and make it 0700."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    return path


def write_private(path: Path, data: bytes) -> None:
    """Atomically replace ``path`` with ``data``, mode 0600: write a fresh
    temporary file (unique name, created 0600) in the same directory, fsync
    it, then ``os.replace`` it into place."""
    private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class DataDirLockedError(RuntimeError):
    """Another runtime (a daemon, an embedded agent or an MCP server) holds
    the data directory. ``holder`` is the kind its note names (``daemon``,
    ``embedded``, ``mcp``), or ``None`` when the note is missing."""

    def __init__(self, message: str, holder: str | None = None) -> None:
        super().__init__(message)
        self.holder = holder


class DataDirAccessError(OSError):
    """This OS user can't open the data directory's lock (another user's,
    such as a daemon in separate-OS-user mode)."""


class SchemaTooNewError(Exception):
    """The file was migrated by a newer version (a downgrade since): this
    one doesn't know its schema, so it neither reads nor changes it."""

    def __init__(self, path: Path, found: int, known: int) -> None:
        super().__init__(
            f"{path} was written by a newer AgentConnect (database schema {found}; this "
            f"version knows {known}): run the newer version. A copy of the data directory "
            "from before the upgrade can be restored only if the newer version has sent and "
            "received nothing and no group has changed since"
        )
        self.found, self.known = found, known


class SchemaTooOldError(Exception):
    """AgentConnect 0.1.x wrote the file, and this version doesn't take it
    over. It wasn't changed, so 0.1.x can still open it. The message, the
    node's, says how to keep the identity."""

    def __init__(self, message: str, found: int | None) -> None:
        super().__init__(message)
        self.found = found


LOCK_HOLDERS = {"daemon": "a daemon", "embedded": "an embedded agent", "mcp": "an MCP server"}


class DataDirLock:
    """An exclusive ``flock`` on ``<data_dir>/daemon.lock``, held for the
    runtime's lifetime, so two runtimes (a daemon, an embedded agent, or a
    tool that opens the same state) never share keys, databases or a mailbox.

    The holder writes ``<owner> <pid>`` into the file, so a second runtime
    can say who has the directory. That note is informational only: the
    ``flock`` is the lock. ``note=False`` (the CLI's identity commands,
    which are no runtime) leaves the last runtime's note as it is."""

    FILE = "daemon.lock"

    def __init__(self, data_dir: Path, owner: str = "daemon", *, note: bool = True) -> None:
        try:
            private_dir(data_dir)
        except PermissionError:
            if not data_dir.is_dir():
                raise
            msg = f"{data_dir}: the data directory belongs to another user"
            raise DataDirAccessError(msg) from None
        # Only the directory's owner (or root) could chmod it: its uid is
        # this user's.
        me = data_dir.stat().st_uid
        self._fd: int | None = _open_lock(data_dir / self.FILE, create=True, owner=me)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            held = self._note(self._fd)
            os.close(self._fd)
            self._fd = None
            holder = "unknown" if held is None else f"{LOCK_HOLDERS[held[0]]}, pid {held[1]}"
            msg = (
                f"another agentconnect runtime ({holder}) is using {data_dir}: "
                "stop it, or use another data directory"
            )
            raise DataDirLockedError(msg, None if held is None else held[0]) from None
        if note:
            os.ftruncate(self._fd, 0)
            os.pwrite(self._fd, f"{owner} {os.getpid()}\n".encode("ascii"), 0)

    @classmethod
    def probe(cls, data_dir: Path) -> tuple[bool, str | None]:
        """Whether a runtime holds ``data_dir`` now, and the kind its note
        names (the holder's, or the last holder's when nobody holds it;
        ``None`` without a note). Takes the lock for an instant when it is
        free, so a runtime that starts at that instant is refused once."""
        try:
            fd = _open_lock(data_dir / cls.FILE, create=False, owner=None)
        except FileNotFoundError:
            return False, None
        except PermissionError:
            msg = f"{data_dir} is not accessible to this user"
            raise DataDirAccessError(msg) from None
        try:
            note = cls._note(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return True, None if note is None else note[0]
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False, None if note is None else note[0]
        finally:
            os.close(fd)

    @classmethod
    def is_held(cls, data_dir: Path) -> bool:
        """Whether a runtime holds ``data_dir`` now, for a check that comes
        while one may be starting: the lock is tried, as :meth:`probe` does,
        only if the process its note names lives. So it isn't taken from under
        a runtime that starts. ``False`` for a directory this user can't read."""
        try:
            fd = os.open(data_dir / cls.FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return False
        try:
            note = cls._note(fd)
        finally:
            os.close(fd)
        if note is None:
            return False
        try:
            os.kill(int(note[1]), 0)
        except PermissionError:
            pass  # another user's process
        except (ProcessLookupError, OverflowError):
            return False
        try:
            return cls.probe(data_dir)[0]
        except OSError:
            return False

    @staticmethod
    def _note(fd: int) -> tuple[str, str] | None:
        """``(kind, pid)`` from the holder's note, or ``None`` when it's
        missing or not ours."""
        words = os.pread(fd, 64, 0).decode("ascii", "replace").split()
        if len(words) != 2 or words[0] not in LOCK_HOLDERS or not words[1].isdigit():  # noqa: PLR2004
            return None
        return words[0], words[1]

    def release(self) -> None:
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None


def _open_lock(path: Path, *, create: bool, owner: int | None) -> int:
    """Open the lock file without following a symlink (``O_NOFOLLOW``), so
    a link planted as ``daemon.lock`` in a directory that was once loose
    can't make the note overwrite its target. It must be a regular file.
    With ``owner`` (this user's uid), it must also be that user's and its
    only link, and it is tightened to 0600."""
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | (os.O_CREAT if create else 0)
    fd = os.open(path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (owner is not None and st.st_uid != owner):
            msg = f"{path} is not a regular file this user owns"
            raise OSError(msg)
        # Another name for the same file (a hard link) would take the note
        # too: the lock must be the file's only name.
        if owner is not None and st.st_nlink != 1:
            msg = f"{path} has more than one link"
            raise OSError(msg)
        if owner is not None and stat.S_IMODE(st.st_mode) != 0o600:  # noqa: PLR2004
            os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _check_name(name: str) -> str:
    if not _NAME.match(name):
        msg = "invalid secret name"
        raise KeystoreNameError(msg)
    return name


class Keystore(Protocol):
    """Named secrets (bytes)."""

    kind: str

    def get(self, name: str) -> bytes | None: ...
    def put(self, name: str, value: bytes) -> None: ...
    def delete(self, name: str) -> None: ...


class FileKeystore:
    """One 0600 file per secret in a 0700 directory."""

    kind = "file"

    def __init__(self, directory: Path) -> None:
        self._dir = private_dir(directory)

    @override
    @override
    def __repr__(self) -> str:
        return "FileKeystore(...)"

    def _path(self, name: str) -> Path:
        return self._dir / _check_name(name).replace("/", "__")

    def get(self, name: str) -> bytes | None:
        p = self._path(name)
        try:
            return p.read_bytes()
        except FileNotFoundError:
            return None

    def put(self, name: str, value: bytes) -> None:
        write_private(self._path(name), value)

    def delete(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)


class KeyringKeystore:
    """The OS keyring (Secret Service, macOS Keychain, Windows Credential Locker).

    Entries live under service ``agentconnect``, with a user name scoped to
    the data directory so several daemons on one host don't collide.
    """

    kind = "keyring"

    def __init__(self, scope: str, backend: keyring.backend.KeyringBackend | None = None) -> None:
        self._scope = hashlib.sha256(scope.encode()).hexdigest()[:16]
        self._backend = backend or keyring.get_keyring()

    @override
    @override
    def __repr__(self) -> str:
        return "KeyringKeystore(...)"

    def _user(self, name: str) -> str:
        return f"{self._scope}/{_check_name(name)}"

    def get(self, name: str) -> bytes | None:
        try:
            raw = self._backend.get_password(SERVICE, self._user(name))
        except keyring.errors.KeyringError:
            msg = "keyring read failed"
            raise KeystoreError(msg) from None
        return None if raw is None else base64.b64decode(raw)

    def put(self, name: str, value: bytes) -> None:
        try:
            self._backend.set_password(SERVICE, self._user(name), base64.b64encode(value).decode())
        except keyring.errors.KeyringError:
            msg = "keyring write failed"
            raise KeystoreError(msg) from None

    def delete(self, name: str) -> None:
        with contextlib.suppress(keyring.errors.PasswordDeleteError):
            self._backend.delete_password(SERVICE, self._user(name))


def keyring_usable(backend: keyring.backend.KeyringBackend | None = None) -> bool:
    """Whether a real keyring backend is configured (not the fail/null ones)."""
    backend = backend or keyring.get_keyring()
    module = type(backend).__module__
    if module.startswith(("keyring.backends.fail", "keyring.backends.null")):
        return False
    try:
        return float(backend.priority) > 0
    except Exception:
        return False


def open_keystore(
    kind: str,
    data_dir: Path,
    backend: keyring.backend.KeyringBackend | None = None,
) -> Keystore:
    """``auto`` picks the keyring when usable, otherwise key files."""
    if kind == "file" or (kind == "auto" and not keyring_usable(backend)):
        return FileKeystore(data_dir / "keys")
    if kind in ("keyring", "auto"):
        if not keyring_usable(backend):
            msg = "no usable OS keyring"
            raise KeystoreError(msg)
        return KeyringKeystore(str(data_dir.resolve()), backend)
    msg = f"unknown keystore {kind!r}"
    raise KeystoreError(msg)
