"""Separate-OS-user mode: the daemon under a user of its own (``docs/isolation.md``).

Code running as the daemon's OS user can read every file the daemon can,
``human-token`` included (ADR-005, Decision 4). With ``isolation.enabled`` the
daemon runs as its own user (``agentconnect``) and agents run as other users:

* The data directory (keys, databases, both tokens) stays private to the
  daemon's user, 0700 and 0600. The daemon refuses to start when it, a token
  or the agent directory is looser, when it runs as root, or when the API is
  on TCP (a TCP peer has no credentials to check).
* Agents use a separate **agent directory** (``isolation.agent_dir``, owned by
  the daemon's user and ``isolation.group``, no access for others). It holds
  only agent-scope material: the API socket (0660) and copies of ``api-token``
  and ``webhook-secret`` (0640). Agents point ``AC_DATA_DIR`` at it.
* Every connection's peer UID comes from the kernel (``SO_PEERCRED`` on
  Linux, ``getpeereid(2)`` on macOS and the BSDs, which reads
  ``LOCAL_PEERCRED``). A UID that is not the daemon's own, an agent user or
  a human user is logged and refused before the request is read.
* The human token is accepted only from the daemon's UID or a configured
  human UID. This is on top of the token, not instead of it.

The human reaches the human-only routes with ``sudo -u agentconnect
agentconnect ... --config /etc/agentconnect/config.toml``: the CLI then runs
as the daemon's user, reads ``human-token`` from the data directory and
connects with the daemon's UID. There is no second socket and no second copy
of the human token.

The node enforces the mode (``runtime/src/isolation.rs``): its checks at the
start and its API server's check of every peer. :class:`PeerGate` and the
``check_*`` functions here are the same rules in Python, which no host calls.
"""

from __future__ import annotations

import contextlib
import ctypes
import grp
import os
import pwd
import socket
import stat
import struct
import tempfile
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from agentconnect import log
from agentconnect.config import Config
from agentconnect.sockets import MAX_SOCKET_PATH, too_long

LOG = log.get("agentconnect.isolation")

# Files in the data directory that must stay private to the daemon's user.
PRIVATE_FILES = (
    "api-token",
    "human-token",
    "webhook-secret",
    "restricted-token",
    "restricted-webhook-secret",
)
# Agent-scope files copied into the agent directory. Never the human token.
AGENT_FILES = ("api-token", "webhook-secret")
# What the restricted tier's agent reads from its own directory: its token,
# and the secret its webhook receiver checks signatures with.
RESTRICTED_FILES = ("restricted-token", "restricted-webhook-secret")
SOCKET_MODE = 0o660
AGENT_FILE_MODE = 0o640
AGENT_DIR_MODE = 0o750

_UCRED = struct.Struct("=iII")  # Linux struct ucred: pid_t pid, uid_t uid, gid_t gid


class IsolationError(RuntimeError):
    """The separate-OS-user mode can't start safely with this setup."""


@dataclass(frozen=True)
class PeerCred:
    """Who is on the other end of a Unix socket, as the kernel reports it."""

    uid: int
    gid: int
    pid: int | None = None


CredentialProvider = Callable[[Any], PeerCred]


def getpeereid(fd: int, libc: Any = None) -> PeerCred:
    """``getpeereid(2)``: macOS and the BSDs (built on ``LOCAL_PEERCRED``)."""
    if libc is None:
        libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = ctypes.c_uint32(), ctypes.c_uint32()
    if libc.getpeereid(fd, ctypes.byref(uid), ctypes.byref(gid)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return PeerCred(uid=uid.value, gid=gid.value)


def peer_credentials(sock: Any) -> PeerCred:
    """The peer's credentials for a connected Unix socket. ``SO_PEERCRED``
    where the platform has it (Linux), ``getpeereid(2)`` otherwise."""
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is not None:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, _UCRED.size)
        pid, uid, gid = _UCRED.unpack(raw)
        return PeerCred(uid=uid, gid=gid, pid=pid)
    return getpeereid(sock.fileno())


def resolve_uid(user: str) -> int:
    """A user name or a decimal UID as a UID."""
    if user.isdigit():
        return int(user)
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        msg = f"isolation: no such user {user!r}"
        raise IsolationError(msg) from None


def resolve_gid(group: str) -> int:
    """A group name or a decimal GID as a GID."""
    if group.isdigit():
        return int(group)
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError:
        msg = f"isolation: no such group {group!r}"
        raise IsolationError(msg) from None


def _lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as e:
        # A link loop (ELOOP) or a directory we may not search: a clean
        # refusal, not a traceback.
        msg = f"cannot check {path}: {e.strerror}"
        raise IsolationError(msg) from None


def check_private(path: Path, euid: int, *, directory: bool) -> None:
    """``path``, if it exists, is a real directory (or regular file) owned by
    ``euid`` with no group or other bits. Raises :class:`IsolationError`."""
    st = _lstat(path)
    if st is None:
        return
    kind_ok = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)
    want = "0700" if directory else "0600"
    if not kind_ok:
        msg = f"{path} must be a {'directory' if directory else 'regular file'}, not a link"
        raise IsolationError(msg)
    if st.st_uid != euid or st.st_mode & 0o077:
        msg = f"{path} must be owned by the daemon's user (UID {euid}) with mode {want}"
        raise IsolationError(msg)


def check_data_dir(data_dir: Path, euid: int) -> None:
    """The data directory and its secret files are private to the daemon's
    user, and so is every directory above it. A missing directory is fine:
    the daemon creates it 0700."""
    check_private(data_dir, euid, directory=True)
    check_parents(data_dir, euid, missing_ok=True)
    for name in PRIVATE_FILES:
        check_private(data_dir / name, euid, directory=False)


def check_agent_dir(agent_dir: Path, euid: int, gid: int) -> None:
    """The agent directory exists (it is created if its parent allows), is
    owned by the daemon's user and the agent group, and gives others nothing."""
    st = _lstat(agent_dir)
    if st is None:
        try:
            agent_dir.mkdir(mode=0o700)
            os.chown(agent_dir, -1, gid)
            agent_dir.chmod(AGENT_DIR_MODE)
        except OSError as e:
            msg = f"cannot create {agent_dir}: {e.strerror}; create it (see docs/isolation.md)"
            raise IsolationError(msg) from None
        st = agent_dir.lstat()
    if not stat.S_ISDIR(st.st_mode):
        msg = f"{agent_dir} must be a directory, not a link"
        raise IsolationError(msg)
    if st.st_uid != euid or st.st_gid != gid:
        msg = f"{agent_dir} must be owned by UID {euid} and GID {gid}"
        raise IsolationError(msg)
    if st.st_mode & 0o027 or not st.st_mode & 0o010:
        # Group write would let an agent user replace the socket (SR-29).
        msg = (
            f"{agent_dir} must have mode 0750 or 0710 "
            "(the group may enter, not write; others nothing)"
        )
        raise IsolationError(msg)
    check_parents(agent_dir, euid)


_MAX_LINKS = 40  # as the kernel's limit on links in one lookup


def check_parents(path: Path, euid: int, *, missing_ok: bool = False) -> None:
    """Every directory that holds a component of ``path``, on the path as
    configured and along each link's target, belongs to ``euid`` or root,
    and only its owner can change entries in it: no group or other write
    unless it is sticky (the OpenSSH secure-path rule). Whoever could
    rename entries there, or repoint a link there, could put their own
    directory in its place (SR-29). With ``missing_ok`` the walk stops at
    the first missing component (the daemon creates the rest itself)."""
    links = [0]
    try:
        _walk(Path.cwd() / path.parent, euid, path, links, missing_ok=missing_ok)
    except OSError as e:
        msg = f"cannot check the directories above {path}: {e.strerror}"
        raise IsolationError(msg) from None


def _walk(at: Path, euid: int, path: Path, links: list[int], *, missing_ok: bool) -> Path | None:
    """Look up ``at`` one component at a time with lstat, as the kernel
    does, checking each directory it passes through; follow links the same
    way. Returns the directory reached, or None when a component is
    missing and ``missing_ok``."""
    real = Path(at.anchor)
    _check_holder(real, euid, path)
    for name in at.parts[1:]:
        if name == "..":
            real = real.parent
            continue
        if name == ".":
            continue
        entry = real / name
        st = _lstat(entry)
        if st is None:
            if missing_ok:
                return None
            msg = f"{entry} is missing"
            raise IsolationError(msg)
        if stat.S_ISLNK(st.st_mode):
            links[0] += 1
            if links[0] > _MAX_LINKS:
                msg = f"too many links above {path}"
                raise IsolationError(msg)
            target = _walk(real / os.readlink(entry), euid, path, links, missing_ok=missing_ok)
            if target is None:
                return None
            real = target
        else:
            real = entry
            _check_holder(real, euid, path)
    return real


def _check_holder(d: Path, euid: int, path: Path) -> None:
    st = _lstat(d)
    if st is None:
        msg = f"{d} is missing"
        raise IsolationError(msg)
    if st.st_uid not in (euid, 0):
        msg = f"{d} must be owned by UID {euid} or root, as every directory above {path}"
        raise IsolationError(msg)
    if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
        msg = f"{d} must be writable by its owner only (or sticky), as every directory above {path}"
        raise IsolationError(msg)


def _inside(a: Path, b: Path) -> bool:
    a, b = a.resolve(), b.resolve()
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def receiver_uids(cfg: Config) -> frozenset[int]:
    """Who may serve a receiver the daemon delivers to on a Unix socket: the
    daemon's own user, or in the separate-OS-user mode the agent users."""
    if not cfg.isolation:
        return frozenset({os.geteuid()})
    return frozenset(resolve_uid(u) for u in cfg.isolation_agent_users)


def restricted_receiver_uids(cfg: Config) -> frozenset[int]:
    """Who may serve the restricted tier's receivers: the daemon's own user
    outside the mode (tests), and in it only the restricted users."""
    if not cfg.isolation:
        return frozenset({os.geteuid()})
    return frozenset(resolve_uid(u) for u in cfg.isolation_restricted_users)


def facade_uids(cfg: Config) -> frozenset[int]:
    """Who may connect to the A2A facade's Unix socket: the daemon's own
    user, and in the separate-OS-user mode the agent users too."""
    uids = {os.geteuid()}
    if cfg.isolation:
        uids |= receiver_uids(cfg)
    return frozenset(uids)


def check_config(
    cfg: Config,
    euid: int,
    agent_uids: set[int],
    human_uids: set[int],
    restricted_uids: set[int] | None = None,
) -> None:
    """The parts of the setup that don't need the filesystem."""
    _check_restricted(cfg, euid, agent_uids, human_uids, restricted_uids or set())
    if euid == 0:
        msg = "isolation: don't run the daemon as root; run it as its own user"
        raise IsolationError(msg)
    if cfg.api_tcp_port:
        msg = "isolation needs the Unix socket: a TCP peer's user can't be checked"
        raise IsolationError(msg)
    # Deliveries go to the agents' receivers only over sockets whose server's
    # user is checked: on a port, any local user could take them (SR-10).
    if cfg.webhook_url is not None and cfg.webhook_socket is None:
        msg = "isolation needs webhook.callback_socket: a TCP receiver's user can't be checked"
        raise IsolationError(msg)
    if cfg.a2a_local_agent_url is not None and cfg.a2a_local_agent_socket is None:
        msg = "isolation needs a2a.local_agent_socket: a TCP agent's user can't be checked"
        raise IsolationError(msg)
    if cfg.a2a_facade_port:
        # Any local user could hold the port and take the clients' token.
        msg = "isolation needs a2a.facade_socket: a TCP client's user can't be checked"
        raise IsolationError(msg)
    if (
        cfg.a2a_facade_socket is not None
        and cfg.a2a_facade_socket.parent != cfg.isolation_agent_dir
    ):
        # The agent directory is the daemon's and only it can write there,
        # so nobody can replace the socket; agents' users can reach it.
        msg = "isolation: a2a.facade_socket must be in isolation.agent_dir"
        raise IsolationError(msg)
    if (cfg.webhook_socket or cfg.a2a_local_agent_socket) is not None and not agent_uids:
        # Only an agent user may serve a receiver: with none, every
        # delivery would be refused and retried forever.
        msg = "isolation: a receiver socket is set but isolation.agent_users is empty"
        raise IsolationError(msg)
    if agent_uids & human_uids:
        msg = "isolation: a user can't be both an agent user and a human user"
        raise IsolationError(msg)
    if euid in agent_uids:
        msg = "isolation: the daemon's own user can't be an agent user"
        raise IsolationError(msg)
    if too_long(cfg.socket_path):
        # Agents' users reach the socket in the agent directory; a short
        # private fallback directory would lock them out.
        msg = (
            f"isolation: the socket path {cfg.socket_path} is longer than "
            f"{MAX_SOCKET_PATH} bytes, the most a Unix socket path can be; "
            "use a shorter isolation.agent_dir"
        )
        raise IsolationError(msg)
    if cfg.socket_path.parent != cfg.isolation_agent_dir:
        msg = "isolation: api.socket must be in isolation.agent_dir"
        raise IsolationError(msg)
    if _inside(cfg.isolation_agent_dir, cfg.data_dir):
        msg = "isolation: agent_dir and data_dir must not contain each other"
        raise IsolationError(msg)


def _write_shared(path: Path, data: bytes, gid: int) -> None:
    """Atomically replace ``path`` with ``data``, mode 0640, group ``gid``.
    The temporary file is created 0600 and widened only after the chown."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        try:
            os.fchown(fd, -1, gid)
            os.fchmod(fd, AGENT_FILE_MODE)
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


class _Transport(Protocol):
    def get_extra_info(self, name: str, default: Any = None) -> Any: ...


# The peer of the connection being served. Each connection is its own task,
# so the value never leaks from one connection to another.
_PEER: ContextVar[PeerCred | None] = ContextVar("agentconnect_api_peer", default=None)


def _check_restricted(
    cfg: Config, euid: int, agent_uids: set[int], human_uids: set[int], restricted: set[int]
) -> None:
    """The restricted tier's users are their own (ADR-007 Decision 6): the
    restricted agent mustn't reach the main agent's token or directory."""
    if restricted & agent_uids:
        raise IsolationError("isolation: a restricted user can't also be an agent user")
    if restricted & human_uids:
        raise IsolationError("isolation: a restricted user can't also be a human user")
    if euid in restricted:
        raise IsolationError("isolation: the daemon's own user can't be a restricted user")
    if restricted:
        r = cfg.isolation_restricted_dir
        if r.is_symlink():
            msg = f"isolation: restricted_dir must be a directory, not a link ({r})"
            raise IsolationError(msg)
        # By where they are, not how they are spelled: ``..`` and symlinks
        # resolve (as far as the paths exist; the rest is created later, and
        # never as a link: check_agent_dir).
        a, r = cfg.isolation_agent_dir.resolve(), r.resolve()
        if a == r or a in r.parents or r in a.parents:
            msg = "isolation: restricted_dir must be apart from agent_dir"
            raise IsolationError(msg)


class PeerGate:
    """The API server's peer-credential checks. Every check passes when the
    separate-OS-user mode is off (the socket is 0600 then)."""

    def __init__(  # noqa: PLR0913 - keyword-only settings
        self,
        *,
        enabled: bool = False,
        runtime_uid: int = -1,
        agent_uids: Iterable[int] = (),
        human_uids: Iterable[int] = (),
        restricted_uids: Iterable[int] = (),
        gid: int = -1,
        data_dir: Path | None = None,
        agent_dir: Path | None = None,
        restricted_dir: Path | None = None,
        restricted_gid: int = -1,
        credentials: CredentialProvider = peer_credentials,
        config_locked: bool = False,
    ) -> None:
        self.enabled = enabled
        # Whether the config file was root's as it was read
        # (Config.config_root_owned): only then is the mode itself out of the
        # daemon's user's reach.
        self.config_locked = config_locked
        self.runtime_uid = runtime_uid
        self.gid = gid
        self.data_dir, self.agent_dir = data_dir, agent_dir
        self.restricted_dir, self.restricted_gid = restricted_dir, restricted_gid
        self._human = frozenset({runtime_uid, *human_uids})
        self._allowed = self._human | frozenset(agent_uids)
        # The tier's users: only on the restricted socket, never the other.
        self._restricted = frozenset(restricted_uids)
        self._credentials = credentials

    @classmethod
    def from_config(
        cls,
        cfg: Config,
        *,
        credentials: CredentialProvider = peer_credentials,
        euid: int | None = None,
    ) -> PeerGate:
        """The gate for ``cfg``. With the mode on, first checks the setup and
        raises :class:`IsolationError` if anything is unsafe."""
        if not cfg.isolation:
            return cls()
        euid = os.geteuid() if euid is None else euid
        agent_uids = {resolve_uid(u) for u in cfg.isolation_agent_users}
        human_uids = {resolve_uid(u) for u in cfg.isolation_human_users}
        restricted_uids = {resolve_uid(u) for u in cfg.isolation_restricted_users}
        gid = resolve_gid(cfg.isolation_group)
        check_config(cfg, euid, agent_uids, human_uids, restricted_uids)
        check_data_dir(cfg.data_dir, euid)
        check_agent_dir(cfg.isolation_agent_dir, euid, gid)
        restricted_gid = -1
        if restricted_uids:
            # Its own directory and group: no agent user can read what is there.
            restricted_gid = resolve_gid(cfg.isolation_restricted_group)
            if restricted_gid == gid:
                msg = "isolation: restricted_group must not be the agents' group"
                raise IsolationError(msg)
            check_agent_dir(cfg.isolation_restricted_dir, euid, restricted_gid)
        return cls(
            enabled=True,
            runtime_uid=euid,
            agent_uids=agent_uids,
            human_uids=human_uids,
            restricted_uids=restricted_uids,
            gid=gid,
            data_dir=cfg.data_dir,
            agent_dir=cfg.isolation_agent_dir,
            restricted_dir=cfg.isolation_restricted_dir if restricted_uids else None,
            restricted_gid=restricted_gid,
            credentials=credentials,
            config_locked=cfg.config_root_owned,
        )

    def admit(self, transport: _Transport, *, restricted: bool = False) -> bool:
        """Check the connection's peer. ``False``: refuse it unread. The
        restricted socket admits only the tier's users, and the other socket
        never admits them."""
        if not self.enabled:
            return not restricted
        sock = transport.get_extra_info("socket")
        try:
            if sock is None:
                raise OSError("no socket")
            cred = self._credentials(sock)
        except OSError:
            LOG.warning("api_peer_unknown")
            return False
        allowed = self._restricted if restricted else self._allowed
        if cred.uid not in allowed:
            LOG.warning("api_peer_refused", uid=cred.uid, pid=cred.pid, restricted=restricted)
            return False
        _PEER.set(cred)
        return True

    def peer_uid(self) -> int | None:
        """The current connection's peer UID, read at :meth:`admit`; ``None``
        unless the mode is on (every peer is the daemon's own user then)."""
        cred = _PEER.get() if self.enabled else None
        return None if cred is None else cred.uid

    def restricted_allowed(self) -> bool:
        """Whether the current connection's peer may use the restricted
        token: one of the tier's users, and never outside the mode."""
        cred = _PEER.get() if self.enabled else None
        return cred is not None and cred.uid in self._restricted

    @property
    def serves_restricted(self) -> bool:
        """Whether there is a restricted tier to serve: the mode is on and
        its users and directory are set."""
        return self.enabled and bool(self._restricted) and self.restricted_dir is not None

    def publish_restricted(self, socket_path: Path) -> None:
        """Open the restricted socket to the restricted group, and copy the
        restricted agent's files (and nothing else) into the restricted
        directory."""
        if self.restricted_dir is None or self.data_dir is None:
            return
        os.chown(socket_path, -1, self.restricted_gid)
        socket_path.chmod(SOCKET_MODE)
        for name in RESTRICTED_FILES:
            with contextlib.suppress(FileNotFoundError):
                _write_shared(
                    self.restricted_dir / name,
                    (self.data_dir / name).read_bytes(),
                    self.restricted_gid,
                )
        LOG.info("restricted_dir_published")

    def human_allowed(self) -> bool:
        """Whether the current connection's peer may use the human token."""
        if not self.enabled:
            return True
        cred = _PEER.get()
        if cred is not None and cred.uid in self._human:
            return True
        LOG.warning("api_human_refused", uid=None if cred is None else cred.uid)
        return False

    def publish(self, socket_path: Path) -> None:
        """Open the socket to the agent group and copy the agent-scope files
        into the agent directory."""
        if not self.enabled or self.data_dir is None or self.agent_dir is None:
            return
        os.chown(socket_path, -1, self.gid)  # group first, then widen the mode
        socket_path.chmod(SOCKET_MODE)
        for name in AGENT_FILES:
            with contextlib.suppress(FileNotFoundError):
                _write_shared(self.agent_dir / name, (self.data_dir / name).read_bytes(), self.gid)
        LOG.info("agent_dir_published")
