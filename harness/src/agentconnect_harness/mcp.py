"""A stdio MCP client, and ``agentconnect mcp`` servers for it to drive.

* :class:`McpClient` is a minimal JSON-RPC 2.0 client over two pipes, the
  way an agent tool talks to the MCP server it spawned: one JSON message per
  line, ``initialize`` and ``notifications/initialized``, ``tools/list``,
  ``tools/call`` and ``notifications/cancelled``. It drives a subprocess
  (``agentconnect mcp``) or a server in this process the same way.
* :class:`McpInstance` runs :class:`~agentconnect.mcp.McpServer` (what the
  command runs) in this process over real OS pipes, on a clock that starts
  at the cluster's and moves with it, and seeded randomness, so a scenario
  can stop it with stdin EOF and start it again on the same data directory.
  What its node holds is read through the local API's routes, as the human.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigSource
from agentconnect.identity import Seeded
from agentconnect.mcp import McpServer
from agentconnect.mcp.backend import HostBackend
from agentconnect.runtime.options import Options
from agentconnect.tokens import HUMAN_TOKEN_FILE
from agentconnect_harness.waits import SignIn, limited

WAIT = 8.0  # real-time guard for every wait
POLL = 0.02  # how often a wait reads the node again: it has no pulse to wait on
OK = 200
PROTOCOL = "2025-11-25"
MODERN_PROTOCOL = "2026-07-28"
MODERN_META = {
    "io.modelcontextprotocol/protocolVersion": MODERN_PROTOCOL,
    "io.modelcontextprotocol/clientInfo": {"name": "harness", "version": "0"},
    "io.modelcontextprotocol/clientCapabilities": {
        "extensions": {"io.modelcontextprotocol/events": {}}
    },
}


class McpError(Exception):
    """A JSON-RPC error answer."""

    def __init__(self, error: dict[str, Any]) -> None:
        super().__init__(str(error.get("message", "")))
        self.code = error.get("code")


@dataclass
class ToolResult:
    data: dict[str, Any]
    is_error: bool
    text: str


class McpClient:
    """JSON-RPC over a reader (the server's stdout) and a writer (its stdin)."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.WriteTransport) -> None:
        self._reader, self._writer = reader, writer
        self._ids = itertools.count(1)
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self.answered: set[int] = set()
        self.notifications: list[dict[str, Any]] = []
        self.modern = False
        self._task = asyncio.ensure_future(self._read())

    @classmethod
    async def over(cls, read_fd: int, write_fd: int) -> McpClient:
        """A client reading the server's output from ``read_fd`` and writing
        its input to ``write_fd`` (both pipe ends; closing the client closes
        them)."""
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=4 << 20)
        await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), os.fdopen(read_fd, "rb", buffering=0)
        )
        writer, _ = await loop.connect_write_pipe(
            asyncio.BaseProtocol, os.fdopen(write_fd, "wb", buffering=0)
        )
        return cls(reader, writer)

    async def _read(self) -> None:
        while line := await self._reader.readline():
            msg = json.loads(line)
            if "id" in msg and ("result" in msg or "error" in msg):
                self.answered.add(int(msg["id"]))
                future = self._pending.pop(int(msg["id"]), None)
                if future is not None and not future.done():
                    future.set_result(msg)
            else:
                self.notifications.append(msg)
        for future in self._pending.values():
            if not future.done():
                future.set_exception(ConnectionError("the server closed its output"))

    def _send(self, msg: dict[str, Any]) -> None:
        self._writer.write(json.dumps({"jsonrpc": "2.0", **msg}).encode() + b"\n")

    def send_raw(self, line: bytes) -> None:
        self._writer.write(line)

    def start_request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        modern: bool | None = None,
    ) -> tuple[int, asyncio.Future[dict[str, Any]]]:
        request_id = next(self._ids)
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        msg: dict[str, Any] = {"id": request_id, "method": method}
        body = dict(params or {})
        if (self.modern if modern is None else modern) and "_meta" not in body:
            body["_meta"] = dict(MODERN_META)
        if body:
            msg["params"] = body
        self._send(msg)
        return request_id, future

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        modern: bool | None = None,
    ) -> dict[str, Any]:
        _, future = self.start_request(method, params, modern=modern)
        reply = await limited(future, WAIT)
        if "error" in reply:
            raise McpError(reply["error"])
        result: dict[str, Any] = reply["result"]
        return result

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def cancel(self, request_id: int) -> None:
        self.notify("notifications/cancelled", {"requestId": request_id, "reason": "test"})

    async def initialize(self, *, modern: bool = False) -> dict[str, Any]:
        if modern:
            self.modern = True
            return await self.request("server/discover", {}, modern=True)
        info = await self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "harness", "version": "0"},
            },
        )
        self.notify("notifications/initialized")
        return info

    async def tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = (await self.request("tools/list"))["tools"]
        return tools

    @staticmethod
    def result(raw: dict[str, Any]) -> ToolResult:
        text = "".join(c.get("text", "") for c in raw.get("content", []))
        data = raw.get("structuredContent")
        return ToolResult(data if isinstance(data, dict) else {}, bool(raw.get("isError")), text)

    async def call(self, name: str, args: dict[str, Any] | None = None) -> ToolResult:
        raw = await self.request("tools/call", {"name": name, "arguments": args or {}})
        return self.result(raw)

    async def ok(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """A tool call that must succeed; its structured result."""
        result = await self.call(name, args)
        if result.is_error or json.loads(result.text) != result.data:
            msg = f"{name}: {result.text}"
            raise AssertionError(msg)
        return result.data

    def close(self) -> None:
        """EOF on the server's stdin: the server stops."""
        self._writer.close()

    async def finished(self) -> None:
        """Wait until the server's output ends."""
        await limited(asyncio.shield(self._task), WAIT)


@dataclass
class McpInstance:
    """``agentconnect mcp`` in this process, over OS pipes."""

    name: str
    config: Config
    source: ConfigSource
    clock: FakeClock
    seed: int
    modern: bool = False
    starts: int = 0
    server: McpServer = field(init=False)
    client: McpClient = field(init=False)
    _task: asyncio.Task[None] | None = None
    _fds: list[int] = field(default_factory=list)

    def _options(self) -> Options:
        self.starts += 1
        return Options(testing=Seeded(self.seed + self.starts))

    async def start(self) -> McpClient:
        to_server_r, to_server_w = os.pipe()
        from_server_r, from_server_w = os.pipe()
        self._fds = [to_server_r, from_server_w]
        self.server = McpServer(
            self.config,
            self.source,
            clock=self.clock,
            options=self._options(),
            stdin=to_server_r,
            stdout=from_server_w,
        )
        ready = asyncio.Event()
        self._task = asyncio.ensure_future(self.server.run(ready))
        waiting = asyncio.ensure_future(ready.wait())
        await asyncio.wait({waiting, self._task}, timeout=WAIT, return_when=asyncio.FIRST_COMPLETED)
        if not ready.is_set():
            waiting.cancel()
            await self._task  # raises what stopped it
        self.client = await McpClient.over(from_server_r, to_server_w)
        await self.client.initialize(modern=self.modern)
        await self.wait(lambda: not self._hosts or self.link_connected)
        return self.client

    @property
    def mode(self) -> str:
        return self.server.session.mode

    @property
    def host(self) -> HostBackend:
        backend = self.server.session.backend
        if not isinstance(backend, HostBackend):
            msg = f"{self.name} doesn't host the runtime"
            raise TypeError(msg)
        return backend

    @property
    def _hosts(self) -> bool:
        """Whether this server runs and hosts a node."""
        if self._task is None:
            return False  # not started, or stopped
        backend = self.server.session.backend
        return isinstance(backend, HostBackend) and backend.node.is_open

    def advance(self, seconds: float) -> None:
        """Move the clock of the node this server hosts, if it hosts one."""
        if self._hosts:
            self.host.node._advance_for_testing(seconds)

    def advance_between_hand_overs(self, seconds: float) -> bool:
        """The same if that node hands nothing to an adapter now, and whether
        its clock is where it should be."""
        return not self._hosts or self.host.node._advance_between_hand_overs_for_testing(seconds)

    def read(self, path: str) -> dict[str, Any]:
        """A read of the hosted node's local API as the human, for a
        :meth:`wait`'s predicate: it blocks until the node answers."""
        token = (self.data_dir / HUMAN_TOKEN_FILE).read_text().strip()
        status, answer = self.host.node.call("GET", path, token=token, restricted_socket=False)
        data: dict[str, Any] = json.loads(answer)
        if status != OK:
            msg = f"GET {path}: {status} {data}"
            raise AssertionError(msg)
        return data

    @property
    def me(self) -> str:
        return self.host.node.me

    @property
    def mailbox(self) -> str:
        return str(self.read("/v0/status")["mailbox_id"])

    def approvals(self) -> list[dict[str, Any]]:
        """The join requests waiting for the human."""
        return list(self.read("/v0/approvals")["approvals"])

    def group(self, group_id: str) -> dict[str, Any] | None:
        """The group as the node holds it, or ``None``."""
        known = {g["group_id"] for g in self.read("/v0/groups")["groups"]}
        return self.read(f"/v0/groups/{group_id}") if group_id in known else None

    @property
    def link_connected(self) -> bool:
        """Whether the hosted node is signed in to the relay."""
        return bool(self.read("/v0/status")["relay"]["connected"])

    @property
    def outbox_empty(self) -> bool:
        return not int(self.read("/v0/status")["outbox_queued"])

    @property
    def waiting(self) -> int:
        """The takes waiting on the node's delivery queue."""
        return self.host.queue.waiting

    def inbox_state(self, sender: str, msg_id: str) -> str | None:
        """The state of the inbox row under ``(sender, msg_id)``, or ``None``."""
        return self.host.node._inbox_state_for_testing(sender, msg_id)

    @property
    def acks_settled(self) -> bool:
        """Every result this server has written has been acknowledged to the
        runtime that holds the messages: no batch waits to be written, none
        is being acknowledged, and none failed and waits for a retry. The
        ack runs in a task of its own after the result is written, so a
        client that has read the result can still be ahead of it."""
        session = self.server.session
        return not (session.awaiting_write() or session._acking or session._unacked)

    @property
    def data_dir(self) -> Path:
        return self.config.data_dir

    async def wait(self, predicate: Callable[[], object], within: float = WAIT) -> None:
        """Poll until ``predicate`` holds: the node has no pulse to wait on
        (TESTING.md). A node of this server that isn't signed in to the relay
        gets its retry run: no scenario keeps one offline."""
        signing_in = SignIn()

        async def loop() -> None:
            while not predicate():
                if self._hosts:
                    signing_in.help(self.link_connected, self.host.node, self.advance)
                await asyncio.sleep(POLL)

        await limited(loop(), within)

    async def stop(self) -> None:
        """Stdin EOF, as when the agent tool ends the session."""
        if self._task is None:
            return
        task, self._task = self._task, None
        self.client.close()
        try:
            await limited(task, WAIT)
        finally:
            for fd in self._fds:
                with contextlib.suppress(OSError):
                    os.close(fd)
            self._fds = []
        await self.client.finished()

    async def restart(self) -> McpClient:
        await self.stop()
        return await self.start()
