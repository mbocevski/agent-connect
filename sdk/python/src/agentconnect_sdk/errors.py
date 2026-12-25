"""Exceptions raised by the SDK."""

from __future__ import annotations


class AgentConnectError(Exception):
    """The daemon refused or could not do something.

    ``code`` is the daemon's error code (``not_found``, ``rate_limited``,
    ``human_only``, ...), ``not_running`` when it can't be reached, or
    ``interrupted`` when its answer to a call that changes something was
    lost, or the embedded runtime stopped during one: the call may or may
    not have happened, so check before you call again. ``status`` is the
    HTTP status (0 when there was none).
    """

    def __init__(self, code: str, message: str, status: int = 0) -> None:
        super().__init__(f"{code}: {message}")
        self.code, self.message, self.status = code, message, status


class SignatureError(Exception):
    """A webhook request is not authentic (bad or missing signature)."""


class SkewError(SignatureError):
    """The request timestamp is too far from now (stale or from the future)."""


class ReplayError(SignatureError):
    """A signature that was already accepted was presented again."""


class PayloadError(ValueError):
    """A webhook or stream payload is not the shape the daemon sends."""


class DataDirLockedError(AgentConnectError):
    """Another runtime (a separate daemon, or another embedded agent) owns
    the embedded agent's data directory. One runtime per identity: use
    another ``name`` or ``data_dir``, or stop the other one."""

    def __init__(self, message: str, holder: str | None = None) -> None:
        super().__init__("locked", message)
        # What holds it: "daemon", "embedded" or "mcp" (None if unknown).
        self.holder = holder


class KeystoreError(AgentConnectError, RuntimeError):
    """The keystore refused the embedded agent's start: its keyring can't be
    reached, say, or it isn't clear which keystore holds the identity. The
    message says what to do; no new identity is made in its place. It is a
    ``RuntimeError`` too, which is what 0.2.0 raised."""

    def __init__(self, message: str) -> None:
        super().__init__("keystore", message)


class SchemaTooNewError(AgentConnectError):
    """A newer AgentConnect version migrated the embedded agent's data
    directory (a downgrade since): this version doesn't know its schema and
    leaves it as it is. Run the newer version."""

    def __init__(self, message: str) -> None:
        super().__init__("schema_too_new", message)


class SchemaTooOldError(AgentConnectError):
    """AgentConnect 0.1.x wrote the embedded agent's data directory, which
    this version doesn't take over and leaves as it is. Give the agent a new
    ``data_dir``; the message says how to keep its identity."""

    def __init__(self, message: str) -> None:
        super().__init__("schema_too_old", message)
