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
start and its API server's check of every peer. Here is what the Python hosts
need of it: the credentials of the peer on a Unix socket, and whose sockets the
A2A facade and the receivers may be.
"""

from __future__ import annotations

import ctypes
import grp
import os
import pwd
import socket
import struct
from dataclasses import dataclass
from typing import Any

from agentconnect.config import Config

_UCRED = struct.Struct("=iII")  # Linux struct ucred: pid_t pid, uid_t uid, gid_t gid


class IsolationError(RuntimeError):
    """The separate-OS-user mode can't start safely with this setup."""


@dataclass(frozen=True)
class PeerCred:
    """Who is on the other end of a Unix socket, as the kernel reports it."""

    uid: int
    gid: int
    pid: int | None = None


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
