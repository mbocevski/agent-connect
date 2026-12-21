"""Vectors of the runtime-api-tcp.json file: what the local API's server
answers on loopback TCP before any route runs (``ApiServer._check_origin``
after ``_handshake``), for the Rust server's TCP listener
(``runtime/tests/api_tcp_vectors.rs``).

Each case opens the real Python runtime, with no relay and its API server
on ``127.0.0.1`` at a free port, its certificate made in a temporary data
directory. It connects as the Python clients do, over TLS trusting only the
pinned certificate (``api_tls.read_pin`` and ``check_peer``), sends the
case's bytes with ``{port}`` replaced by the port, closes its writing side,
and records the bytes answered. No token is sent.

A case is ``same`` when the Python refuses the request before routing it
(an ``Origin``, a ``Host`` that doesn't name the listener): the Rust server
must answer the same bytes. It is ``routed`` when the Python lets it through
to the routes: the Rust server must too.
"""

import asyncio
import socket
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentconnect.api_tls import check_peer, read_pin
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime

FILE = "runtime-api-tcp.json"
SEED = 760

_SAME = "same"
_ROUTED = "routed"


def _cases() -> list[dict[str, Any]]:
    get = "GET /v0/status HTTP/1.1\r\n"
    return [
        {
            "name": "origin",
            "kind": _SAME,
            "bytes": get + "Host: 127.0.0.1:{port}\r\nOrigin: https://example.org\r\n\r\n",
        },
        {
            "name": "origin_empty",
            "kind": _SAME,
            "bytes": get + "Host: 127.0.0.1:{port}\r\nOrigin: \r\n\r\n",
        },
        {
            "name": "origin_and_another_host",
            "kind": _SAME,
            "bytes": get + "Host: evil.example.org\r\nOrigin: null\r\n\r\n",
        },
        {"name": "no_host", "kind": _SAME, "bytes": get + "\r\n"},
        {
            "name": "host_another_name",
            "kind": _SAME,
            "bytes": get + "Host: evil.example.org\r\n\r\n",
        },
        {"name": "host_without_port", "kind": _SAME, "bytes": get + "Host: 127.0.0.1\r\n\r\n"},
        {"name": "host_another_port", "kind": _SAME, "bytes": get + "Host: 127.0.0.1:1\r\n\r\n"},
        {"name": "host_upper_case", "kind": _SAME, "bytes": get + "Host: LOCALHOST:{port}\r\n\r\n"},
        {"name": "host_ipv6", "kind": _SAME, "bytes": get + "Host: [::1]:{port}\r\n\r\n"},
        {
            "name": "refused_with_a_body",
            "kind": _SAME,
            "bytes": "POST /v0/groups HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
        },
        {"name": "host_address", "kind": _ROUTED, "bytes": get + "Host: 127.0.0.1:{port}\r\n\r\n"},
        {
            "name": "host_localhost",
            "kind": _ROUTED,
            "bytes": get + "Host: localhost:{port}\r\n\r\n",
        },
        {
            "name": "host_spaced",
            "kind": _ROUTED,
            "bytes": get + "Host:   localhost:{port}  \r\n\r\n",
        },
    ]


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _exchange(port: int, data_dir: Path, data: bytes) -> bytes:
    """Send ``data`` on a new pinned TLS connection, close its writing
    side, and read what is answered until the server closes it."""
    pin = read_pin(data_dir)
    with (
        socket.create_connection(("127.0.0.1", port), timeout=10) as raw,
        pin.context.wrap_socket(raw, server_hostname="127.0.0.1") as tls,
    ):
        check_peer(tls, pin)
        tls.sendall(data)
        answer = b""
        while chunk := tls.recv(65536):
            answer += chunk
        return answer


async def _record(cases: list[dict[str, Any]]) -> None:
    with tempfile.TemporaryDirectory() as d:
        data = Path(d) / "data"
        port = _free_port()
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_tcp_port=port,
        )
        runtime = Runtime(
            config,
            clock=FakeClock(datetime.fromtimestamp(1_800_000_000, UTC)),
            keystore=FileKeystore(data / "keys"),
            options=Options(testing=Seeded(SEED)),
        )
        async with runtime:
            for case in cases:
                sent = case["bytes"].replace("{port}", str(port)).encode("latin-1")
                answer = await asyncio.to_thread(_exchange, port, data, sent)
                case["answer"] = answer.decode("latin-1")


def vectors(_gen: Any) -> dict[str, Any]:
    cases = _cases()
    asyncio.run(_record(cases))
    for case in cases:
        if case["kind"] == _ROUTED:
            # What the routes answer is the routes' (the token is checked
            # there): kept as the Python's, compared by status only.
            case["answer"] = case["answer"].split("\r\n", 1)[0]
    return {
        "about": (
            "What the Python local API's server answers on loopback TCP, over TLS with its "
            "pinned certificate, before any route runs: a request with an Origin, or a Host "
            "that doesn't name the listener, is refused 403; one naming it is routed. {port} "
            "in the bytes is the listener's port."
        ),
        "cases": cases,
    }
