"""Structured JSON logging that can't leak message content.

Rules (AGENTS.md): never log message bodies, keys, secrets or invite URLs.
Identifiers (group ids, mailbox ids, identities, msg_ids) are logged only as
:func:`hid` tags.

Every logger from :func:`get` runs one fixed processor chain, whatever the
embedding application did to structlog's global configuration (the default
console renderer prints each frame's local variables with a traceback, and
those locals are envelopes, plaintext and secrets). The chain:

* drops events below the level set by :func:`configure` (INFO by default);
* leaves out the lines of a kind that come too often, and counts them
  (:mod:`agentconnect.log_limit`);
* replaces the value of any field whose name suggests content
  (:data:`REDACTED_FIELDS`) with ``"[redacted]"``;
* renders exceptions as a plain traceback: file, line and source text, never
  local variables;
* writes one JSON object per line to ``sys.stderr`` (looked up per event).
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import threading
import time
import traceback
from collections.abc import MutableMapping
from typing import Any

import structlog

from agentconnect.log_limit import LAST_LINE, Limit, kind_of

EventDict = MutableMapping[str, Any]

REDACTED_FIELDS = frozenset(
    {
        "body",
        "card",
        "content",
        "ct",
        "db_key",
        "delivery",
        "env",
        "frame",
        "inner",
        "invite_secret",
        "key",
        "nonce",
        "payload",
        "plaintext",
        "raw",
        "request",
        "secret",
        "sig",
        "text",
        "token",
        "url",
    }
)

_LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "warn": logging.WARNING,
    "error": logging.ERROR,
    "exception": logging.ERROR,
    "critical": logging.CRITICAL,
    "fatal": logging.CRITICAL,
}
_state = {"level": logging.INFO}


def hid(value: str | bytes | None) -> str:
    """A short, stable tag for an identifier: the first 8 hex of SHA-256."""
    if value is None:
        return "-"
    raw = value.encode() if isinstance(value, str) else value
    return hashlib.sha256(raw).hexdigest()[:8]


def _filter(_logger: Any, method: str, event: EventDict) -> EventDict:
    if _LEVELS.get(method, logging.INFO) < _state["level"]:
        raise structlog.DropEvent
    return event


class _Limited:
    """Leaves out the lines of a kind beyond its budget. How many were is
    logged before the next line, once a minute at most, and always before a
    stop's last one."""

    def __init__(self) -> None:
        self._limit = Limit()
        self._lock = threading.Lock()
        self.now = time.monotonic

    def reset(self) -> None:
        with self._lock:
            self._limit = Limit()

    def __call__(self, _logger: Any, _method: str, event: EventDict) -> EventDict:
        now = self.now()
        kind, group = kind_of(str(event.get("event")), event.get("type")), event.get("group")
        with self._lock:
            due = self._limit.due(kind, now)
            admitted = self._limit.admits(kind, None if group is None else str(group), now)
        for left_out, count in due:
            _LEFT_OUT.warning("log_lines_left_out", type=left_out, count=count)
        if not admitted:
            raise structlog.DropEvent
        return event


def _redact(_logger: Any, _method: str, event: EventDict) -> EventDict:
    for k in event:
        if k in REDACTED_FIELDS:
            event[k] = "[redacted]"
    return event


def _exc_info(_logger: Any, method: str, event: EventDict) -> EventDict:
    """Plain tracebacks only (no locals, no rich rendering)."""
    exc = event.pop("exc_info", None)
    if method == "exception" and exc is None:
        exc = True
    if exc:
        info = sys.exc_info() if exc is True else exc
        if isinstance(info, BaseException):
            info = (type(info), info, info.__traceback__)
        if isinstance(info, tuple) and info[0] is not None:
            event["exception"] = "".join(traceback.format_exception(*info))
    return event


def _render(_logger: Any, _method: str, event: EventDict) -> str:
    return json.dumps(dict(event), default=str, sort_keys=True)


#: One for the process: every logger's lines go to the same place.
LIMITED = _Limited()

PROCESSORS = [
    _filter,
    LIMITED,
    structlog.contextvars.merge_contextvars,
    structlog.processors.add_log_level,
    structlog.processors.TimeStamper(fmt="iso", utc=True),
    _redact,
    _exc_info,
    _render,
]


class _Stderr:
    """Writes each rendered line to the current ``sys.stderr``."""

    def msg(self, message: str) -> None:
        # One call: ``print`` writes the line break on its own, and another
        # writer of stderr (the panic report, a thread) can get in between.
        sys.stderr.write(message + "\n")
        sys.stderr.flush()

    debug = info = warning = warn = error = exception = critical = fatal = log = msg


def configure(level: int = logging.INFO) -> None:
    """Set the level (``agentconnect daemon run`` calls this at start), and
    give stdlib logging (asyncio, httpx, websockets) a plain formatter, which
    never prints local variables."""
    _state["level"] = level
    logging.basicConfig(
        level=max(level, logging.WARNING),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def get(name: str) -> Any:
    return structlog.wrap_logger(
        _Stderr(), processors=PROCESSORS, wrapper_class=structlog.BoundLogger
    ).bind(logger=name)


#: Reports what :data:`LIMITED` left out.
_LEFT_OUT = get("agentconnect.log")

#: The fields every line carries already: a node's record can't set them.
_OWN_KEYS = frozenset({"event", "level", "logger", "timestamp"})
_NODE_LEVELS = frozenset({"debug", "info", "warning", "error", "critical"})


class _NodeLines:
    """The nodes opened in this process whose last line isn't written yet,
    counted once their lines come here (:func:`forward_node_logs`)."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._forwarded = False
        self._open = 0

    def forwarded(self) -> None:
        with self._changed:
            self._forwarded = True

    def opened(self) -> None:
        with self._changed:
            self._open += self._forwarded

    def ended(self) -> None:
        with self._changed:
            self._open = max(0, self._open - 1)
            self._changed.notify_all()

    def wait(self, timeout: float) -> bool:
        with self._changed:
            return self._changed.wait_for(lambda: not self._open, timeout)


_node_lines = _NodeLines()


def node_opened() -> None:
    """A node was opened in this process: its last line is still to come."""
    _node_lines.opened()


def wait_for_last_line(timeout: float = 1.0) -> bool:
    """Wait until the log has the ``daemon_stopped`` of every node of this
    process, for ``timeout`` seconds at most, and say whether it has. Without
    a node there is nothing to wait for. For a host whose process ends next:
    a thread of its own writes the nodes' lines (:func:`forward_node_logs`),
    and those it hasn't written by then would be lost."""
    return _node_lines.wait(timeout)


def forward_node_logs(name: str = "agentconnect.node") -> bool:
    """Write what a Rust node logs at info or above through this module's
    chain, under the logger ``name``: one line per record, with its level,
    event name and fields, which the node's log seam has already redacted
    (and the chain redacts again). A host that runs a node calls this once at
    start; until then the node's records go nowhere. The node never waits
    for this writer: records it can't keep up with are dropped, oldest
    first, and a ``node_log_dropped`` line says how many. ``False``, with
    nothing changed, when the process already sends the records elsewhere or
    the writer's thread can't be started."""
    import agentconnect_core  # noqa: PLC0415 (a host without a node never needs it)

    logger = get(name)

    def write(level: str, event: str, origin: str, fields_json: str) -> None:
        fields = {k: v for k, v in json.loads(fields_json).items() if k not in _OWN_KEYS}
        method = level if level in _NODE_LEVELS else "info"
        try:
            getattr(logger, method)(event, source=origin, **fields)
        finally:  # a log that can't be written has nothing to wait for
            if event == LAST_LINE:
                _node_lines.ended()

    if not agentconnect_core.forward_node_logs(write):
        return False
    _node_lines.forwarded()
    return True
