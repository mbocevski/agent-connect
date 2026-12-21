"""The ``rust`` host's node: the Rust runtime through core-py's
``agentconnect_core.Node``, driven only through its public surfaces
(harness/CONTRACT.md).

It opens with the config tables a Python host's config gives, the cluster's
seed and a clock that starts at the cluster's and moves when the cluster's
:meth:`~agentconnect_harness.cluster.Cluster.advance` moves it. Its local API
is served on its socket (``Node.serve``), and a scenario calls it with the
human or agent token, as a client does. The node has no change pulse, so a
wait polls (TESTING.md), and also wakes on a frame through any node's relay
proxy."""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE
from agentconnect_harness.proxy import RelayProxy

#: How often a wait reads the node again: it has no pulse to wait on.
POLL = 0.001

OK = 200


class ApiCallError(Exception):
    """A local-API call answered with an error: its status and body."""

    def __init__(self, status: int, body: dict[str, Any]) -> None:
        super().__init__(f"{status} {body.get('code')}: {body.get('message')}")
        self.status = status
        self.body = body


@dataclass
class RustNode:
    """A node on the Rust runtime, in a cluster."""

    name: str
    tables: dict[str, Any]
    data_dir: Path
    proxy: RelayProxy
    clock: FakeClock
    seed: int
    host: str = "rust"
    peers: list[Any] = field(default_factory=list, repr=False, compare=False)
    native: ac.Node | None = None
    # A short directory for the API socket: pytest's paths can be too long.
    _sockdir: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="ac-")))

    @property
    def socket(self) -> Path:
        return self._sockdir / "api.sock"

    async def start(self) -> None:
        tables = {**self.tables, "api": {"socket": str(self.socket)}}
        self.native = ac.Node._open_for_testing(
            json.dumps(tables),
            config_path=self.data_dir / "config.toml",
            root_owned=False,
            environ={},
            volatile_keys={},
            seed=self.seed,
            now_secs=self.clock.now().timestamp(),
        )
        # No separate-OS-user mode here: standing rules don't count, and
        # there is no restricted tier.
        self.native.start(rules_active=False, serves_restricted=False, deliveries=True)
        self.native.serve()
        await self.connected()

    async def stop(self) -> None:
        if self.native is not None:
            native, self.native = self.native, None
            await native.stop()
        shutil.rmtree(self._sockdir, ignore_errors=True)

    def advance(self, seconds: float) -> None:
        """Move the node's clock, as the cluster moves its own."""
        if self.native is not None:
            self.native._advance_for_testing(seconds)

    def token(self, scope: str = "human") -> str:
        name = HUMAN_TOKEN_FILE if scope == "human" else API_TOKEN_FILE
        return (self.data_dir / name).read_text().strip()

    async def api(
        self, method: str, path: str, body: Any = None, *, scope: str = "human"
    ) -> dict[str, Any]:
        """Call the node's local API with the scope's token; an error
        answer raises :class:`ApiCallError`."""
        status, answer = await self.request(method, path, body, token=self.token(scope))
        if status != OK:
            raise ApiCallError(status, answer)
        return answer

    async def request(
        self, method: str, path: str, body: Any = None, *, token: str | None
    ) -> tuple[int, dict[str, Any]]:
        """One request over the node's socket, as a client sends it: the
        answer's status and JSON."""
        reader, writer = await asyncio.open_unix_connection(str(self.socket))
        try:
            payload = b"" if body is None else json.dumps(body).encode()
            head = [
                f"{method} {path} HTTP/1.1",
                "Host: localhost",
                "Connection: close",
                f"Content-Length: {len(payload)}",
            ]
            if token is not None:
                head.append(f"Authorization: Bearer {token}")
            if body is not None:
                head.append("Content-Type: application/json")
            writer.write(("\r\n".join(head) + "\r\n\r\n").encode() + payload)
            await writer.drain()
            raw = await reader.read()
        finally:
            writer.close()
        status_line, _, rest = raw.partition(b"\r\n")
        _, _, answer = rest.partition(b"\r\n\r\n")
        return int(status_line.split()[1]), json.loads(answer)

    async def status(self) -> dict[str, Any]:
        return await self.api("GET", "/v0/status")

    async def connected(self) -> None:
        from agentconnect_harness.cluster import WAIT  # noqa: PLC0415 (a cycle)

        async def up() -> None:
            # No pulse on the node: polled (TESTING.md).
            while not (await self.status())["relay"]["connected"]:  # noqa: ASYNC110
                await asyncio.sleep(POLL)

        await asyncio.wait_for(up(), WAIT)

    @property
    def me(self) -> str:
        if self.native is None:
            msg = "the node is stopped"
            raise RuntimeError(msg)
        return self.native.me

    async def wait(self, predicate: Callable[[], bool], within: float | None = None) -> None:
        """Wait until ``predicate`` holds: it is read again on a frame
        through any node's relay proxy, and every :data:`POLL` seconds."""
        from agentconnect_harness.cluster import WAIT  # noqa: PLC0415 (a cycle)

        async def loop() -> None:
            while True:
                proxies = [n.proxy for n in {id(n): n for n in (self, *self.peers)}.values()]
                for proxy in proxies:  # clear before checking: no pulse is lost
                    proxy.changed.clear()
                if predicate():
                    return
                waits = [asyncio.ensure_future(p.changed.wait()) for p in proxies]
                try:
                    await asyncio.wait(waits, timeout=POLL, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for w in waits:
                        w.cancel()

        await asyncio.wait_for(loop(), WAIT if within is None else within)
