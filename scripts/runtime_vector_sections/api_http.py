"""Vectors of the runtime-api-http.json file: how the local API's server
reads a request and what it answers before any route runs
(``ApiServer._request``, ``_read_head``, ``_reply``), for the Rust
server's reader (``runtime/tests/api_http_vectors.rs``).

Each case opens the real Python runtime, with no relay and its API server
on a Unix socket in a temporary directory, sends the case's bytes on a new
connection, closes its writing side, and records the bytes answered. The
runtime's identity comes from a fixed seed and its clock is a fake one, so
nothing in the answers varies between runs. No token is sent.

A case is ``same`` when the Python refuses the request before routing it:
the Rust server must answer the same bytes. It is ``rust_refuses`` when the
Python reads something ambiguous leniently and routes it (two
``Content-Length`` headers, a ``Transfer-Encoding``, an obs-fold, a bare LF,
a byte that isn't ASCII, a request line with an extra space, an unknown
version): the Rust reader refuses it as malformed instead, a deliberate
difference, and the Python's answer is kept here as the record of it.
"""

import asyncio
import json
import socket
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.runtime.api import MAX_HEADER, ROUTE_SPECS, ApiServer, Route
from agentconnect.runtime.errors import ApiError

FILE = "runtime-api-http.json"
SEED = 678

# What the Python refuses before routing, and what it routes although the
# Rust reader refuses it.
_SAME = "same"
_RUST_REFUSES = "rust_refuses"


def _long(total: int, *, ended: bool) -> bytes:
    """A head of ``total`` bytes: one header padded to fill it, ended by the
    blank line or not."""
    start = b"GET /v0/status HTTP/1.1\r\nX: "
    end = b"\r\n\r\n" if ended else b""
    return start + b"a" * (total - len(start) - len(end)) + end


def _cases() -> list[dict[str, Any]]:
    status = b"GET /v0/status HTTP/1.1\r\n"
    return [
        {"name": "not_a_request_line", "kind": _SAME, "bytes": b"nonsense\r\n\r\n"},
        {"name": "two_parts", "kind": _SAME, "bytes": b"GET /v0/status\r\n\r\n"},
        {
            "name": "length_not_a_number",
            "kind": _SAME,
            "bytes": status + b"Content-Length: x\r\n\r\n",
        },
        {
            "name": "length_too_large",
            "kind": _SAME,
            "bytes": status + b"Content-Length: 1048577\r\n\r\n",
        },
        {
            "name": "length_negative",
            "kind": _SAME,
            "bytes": status + b"Content-Length: -1\r\n\r\n",
        },
        {
            "name": "body_cut_short",
            "kind": _SAME,
            "bytes": b"POST /v0/status HTTP/1.1\r\nContent-Length: 5\r\n\r\nab",
        },
        {"name": "head_cut_short", "kind": _SAME, "bytes": b"GET /v0/st"},
        # Past the reader's reach, exactly as far as it reads.
        {
            "name": "head_past_reach",
            "kind": _SAME,
            "bytes": _long(MAX_HEADER + 5, ended=False),
        },
        # Found within reach, longer than MAX_HEADER in all.
        {
            "name": "head_too_large",
            "kind": _SAME,
            "bytes": _long(MAX_HEADER + 3, ended=True),
        },
        {
            "name": "transfer_encoding",
            "kind": _RUST_REFUSES,
            "bytes": status + b"Transfer-Encoding: chunked\r\n\r\n",
        },
        {
            "name": "two_lengths",
            "kind": _RUST_REFUSES,
            "bytes": status + b"Content-Length: 1\r\nContent-Length: 0\r\n\r\n",
        },
        {
            "name": "length_with_a_sign",
            "kind": _RUST_REFUSES,
            "bytes": status + b"Content-Length: +0\r\n\r\n",
        },
        {
            "name": "length_with_an_underscore",
            "kind": _RUST_REFUSES,
            "bytes": status + b"Content-Length: 0_0\r\n\r\n",
        },
        {
            "name": "length_empty",
            "kind": _RUST_REFUSES,
            "bytes": status + b"Content-Length: \r\n\r\n",
        },
        {
            "name": "obs_fold",
            "kind": _RUST_REFUSES,
            "bytes": status + b"X: a\r\n b\r\n\r\n",
        },
        {
            "name": "line_without_a_colon",
            "kind": _RUST_REFUSES,
            "bytes": status + b"no colon\r\n\r\n",
        },
        {
            "name": "bare_lf",
            "kind": _RUST_REFUSES,
            "bytes": status + b"X: a\nY: b\r\n\r\n",
        },
        {
            "name": "not_ascii",
            "kind": _RUST_REFUSES,
            "bytes": status + "X: é\r\n\r\n".encode("latin-1"),
        },
        {
            "name": "extra_space",
            "kind": _RUST_REFUSES,
            "bytes": b"GET  /v0/status HTTP/1.1\r\n\r\n",
        },
        {
            "name": "unknown_version",
            "kind": _RUST_REFUSES,
            "bytes": b"GET /v0/status HTTP/2\r\n\r\n",
        },
        {
            "name": "two_authorizations",
            "kind": _RUST_REFUSES,
            "bytes": status + b"Authorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n",
        },
    ]


def _exchange(path: Path, data: bytes) -> bytes:
    """Send ``data`` on a new connection, close its writing side, and read
    what is answered until the server closes it."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(str(path))
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
        return answer


async def _record(cases: list[dict[str, Any]]) -> None:
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        sock = Path(d) / "s.sock"
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=sock,
        )
        runtime = Runtime(
            config,
            clock=FakeClock(datetime.fromtimestamp(1_800_000_000, UTC)),
            keystore=FileKeystore(data / "keys"),
            options=Options(testing=Seeded(SEED)),
        )
        async with runtime:
            for case in cases:
                answer = await asyncio.to_thread(_exchange, sock, case["bytes"])
                case["answer"] = answer.decode("latin-1")
                case["bytes"] = case["bytes"].decode("latin-1")


# Bodies as a route's handler gets them (``ApiServer._run``): a repeated key
# keeps its first place and takes its last value, at any depth.
_BODIES = [
    b"",
    b"{}",
    b'{"a": 1, "a": 2}',
    b'{"b": 0, "a": 1, "b": 2}',
    b'{"a": {"x": 1, "y": 0, "x": 2}, "a": {"y": 3}}',
    b'{"a": [1, {"k": 1, "k": 2}]}',
    b"[]",
    b'"text"',
    b"x",
    b'{"a": 1} trailing',
    b"\xff",
]


async def _bodies() -> list[dict[str, Any]]:
    async def echo(_args: dict[str, str], data: dict[str, Any]) -> dict[str, Any]:
        return data

    route = Route("POST", "/", echo)
    out = []
    for body in _BODIES:
        try:
            _status, data = await ApiServer._run(route, {}, body)
            answer: dict[str, Any] = {"data": json.dumps(data)}
        except ApiError as e:
            answer = {"status": e.status, "code": e.code, "message": str(e)}
        out.append({"body": body.decode("latin-1"), **answer})
    return out


# Targets as the Python's ``_route`` matches them (its own regexes, in the
# table's order, the path before any ``?``): the route's path, or 405 or 404.
# A ``.`` or ``..`` parameter the Rust table refuses (404) where the Python
# takes it.
_TARGETS = [
    ("GET", "/v0/status", _SAME),
    ("DELETE", "/v0/status", _SAME),
    ("GET", "/v0/nowhere", _SAME),
    ("GET", "/v0/status?x=1&y", _SAME),
    ("GET", "/v0/status/", _SAME),
    ("GET", "/v0/%73tatus", _SAME),
    ("GET", "/v0/trust/rules/preview", _SAME),
    ("DELETE", "/v0/invites/accept", _SAME),
    ("GET", "/v0/groups/a.b-c_9:z/safety", _SAME),
    ("GET", "/v0/groups/.../safety", _SAME),
    ("GET", "/v0/groups/%2E%2E/safety", _SAME),
    ("GET", "/v0/groups/a/b/safety", _SAME),
    ("GET", "/v0/groups/../safety", _RUST_REFUSES),
    ("GET", "/v0/groups/./safety", _RUST_REFUSES),
    ("POST", "/v0/groups/../safety", _RUST_REFUSES),
    ("DELETE", "/v0/trust/rules/..", _RUST_REFUSES),
    ("GET", "/v0/trust/rules/.", _RUST_REFUSES),
]


def _routing() -> list[dict[str, Any]]:
    async def nothing(_args: dict[str, str], _data: dict[str, Any]) -> dict[str, Any]:
        return {}

    routes = [Route(s.method, s.path, nothing) for s in ROUTE_SPECS]
    out = []
    for method, target, kind in _TARGETS:
        path = target.partition("?")[0]
        found: str | int = 404
        for spec, route in zip(ROUTE_SPECS, routes, strict=True):
            if route.regex.match(path):
                if route.method == method:
                    found = spec.path
                    break
                found = 405
        out.append({"method": method, "target": target, "kind": kind, "python": found})
    return out


def vectors(gen: Any) -> dict[str, Any]:
    del gen
    cases = _cases()
    asyncio.run(_record(cases))
    bodies = asyncio.run(_bodies())
    return {
        "about": (
            "what the local API's server answers before any route runs; bytes as latin-1 text"
        ),
        "max_header": MAX_HEADER,
        "cases": cases,
        "bodies": bodies,
        "routing": _routing(),
    }
