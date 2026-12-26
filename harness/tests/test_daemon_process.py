"""`agentconnect daemon run` as a process of its own, with a relay and a
peer, stopped by signals while its agent has a message. What a stop does
inside one process is in ``test_slow_agents.py``."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import sys
import tempfile
import threading
from collections.abc import AsyncGenerator, Callable, Iterator
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingTCPServer
from typing import Any, Protocol, override

import pytest
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types import Message, Part, Role

from agentconnect.apiclient import ApiClient
from agentconnect.config import load_config
from agentconnect_harness.a2a_agents import AgentServer
from agentconnect_harness.relay import RelayProcess

#: Real seconds until a process or a message is there, on a loaded machine.
WAIT = 20
#: Real seconds between two looks at what nothing here is told of.
POLL = 0.02


async def _until(what: Callable[[], bool]) -> None:
    async with asyncio.timeout(WAIT):
        while not what():  # noqa: ASYNC110 (another process: polled)
            await asyncio.sleep(POLL)


class Held(Protocol):
    """An agent that keeps its answer back until ``release``, and the id of
    each request for a message it got."""

    config: str
    asked: list[str]

    def release(self) -> None: ...


class LocalServer(ThreadingTCPServer):
    """``ThreadingHTTPServer`` without its look-up of the address's name,
    which took half a minute on a macOS runner."""

    daemon_threads = True


class HeldWebhook:
    def __init__(self) -> None:
        self.asked: list[str] = []
        self._go = threading.Event()
        held = self

        class Handler(BaseHTTPRequestHandler):
            @override
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                if body["event"] == "message":
                    held.asked.append(body["msg_id"])
                    held._go.wait(WAIT)
                try:
                    self.send_response(204)
                    self.end_headers()
                except OSError:
                    pass  # the daemon has gone

        self.server = LocalServer(("127.0.0.1", 0), Handler)
        port = self.server.server_address[1]
        self.config = f'[webhook]\ncallback_url = "http://127.0.0.1:{port}/"\n'

    def release(self) -> None:
        self._go.set()


class HeldA2A(AgentExecutor):
    def __init__(self) -> None:
        self.asked: list[str] = []
        self.config = ""
        self._go = asyncio.Event()

    def release(self) -> None:
        self._go.set()

    @override
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        assert context.message is not None
        self.asked.append(context.message.message_id)
        await self._go.wait()
        reply = Message(role=Role.ROLE_AGENT, message_id="r1", parts=[Part(text="done")])
        await event_queue.enqueue_event(reply)

    @override
    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise NotImplementedError


@asynccontextmanager
async def _held(name: str) -> AsyncGenerator[Held]:
    if name == "webhook":
        webhook = HeldWebhook()
        serving = threading.Thread(target=webhook.server.serve_forever, daemon=True)
        serving.start()
        try:
            yield webhook
        finally:
            webhook.release()
            await asyncio.to_thread(webhook.server.shutdown)
            webhook.server.server_close()
        return
    executor = HeldA2A()
    server = AgentServer(executor, "held")
    await server.start()
    executor.config = f'[a2a]\nlocal_agent_url = "{server.url}"\n'
    try:
        yield executor
    finally:
        executor.release()
        await server.stop()


class Daemon:
    """The daemon's process, and its human's calls. Its files are in ``at``,
    pytest's, which ``just test`` keeps in memory: a first start writes about
    200 times through to the disk, which takes many seconds on a busy one. Then
    its ``socket`` has to be elsewhere, on a short path."""

    def __init__(
        self,
        at: Path,
        relay: RelayProcess,
        adapter: str,
        more: str = "",
        *,
        socket: Path | None = None,
    ) -> None:
        at.mkdir()
        self.config = at / "config.toml"
        self.config.write_text(
            f'[relay]\nurl = "{relay.ws_url}"\nhost = "{relay.host}"\n'
            f'[daemon]\ndata_dir = "{at / "data"}"\nkeystore = "file"\nadapters = ["{adapter}"]\n'
            f'[policy]\nauto_approve = true\n[api]\nsocket = "{socket or at / "api.sock"}"\n{more}',
            encoding="utf-8",
        )
        self.proc: asyncio.subprocess.Process | None = None
        self.logged: list[str] = []
        self._reading: asyncio.Task[None] | None = None

    async def start(self) -> None:
        self.logged = []
        run = "from agentconnect.cli import app; app()"
        self.proc = await asyncio.create_subprocess_exec(
            *(sys.executable, "-c", run, "daemon", "run", "--config", str(self.config)),
            env={k: v for k, v in os.environ.items() if not k.startswith("AC_")},
            stderr=asyncio.subprocess.PIPE,
        )
        assert self.proc.stderr is not None
        reading = asyncio.ensure_future(self._read(self.proc.stderr))
        self._reading = reading
        try:
            await _until(
                lambda: reading.done() or any('"api_listening"' in line for line in self.logged)
            )
        except TimeoutError as e:
            msg = f"not listening after {WAIT} s; logged: {self.logged}"
            raise TimeoutError(msg) from e
        assert not reading.done(), self.logged

    async def _read(self, stderr: asyncio.StreamReader) -> None:
        async for line in stderr:
            self.logged.append(line.decode())

    async def _ended(self) -> int:
        assert self.proc is not None
        assert self._reading is not None
        async with asyncio.timeout(WAIT):
            await self._reading
            return await self.proc.wait()

    async def call(self, method: str, path: str, body: Any = None) -> Any:
        client = ApiClient(load_config(self.config), human=True)
        return await asyncio.to_thread(client.request, method, path, body)

    async def _stops(self) -> None:
        """The stop is under way: the API refuses."""
        async with asyncio.timeout(WAIT):
            while True:
                try:
                    await self.call("GET", "/v0/status")
                except Exception:  # however it is refused
                    return
                await asyncio.sleep(POLL)

    async def signalled(self, sig: signal.Signals) -> int:
        """``sig``, and once more as the stop is under way: the exit code."""
        assert self.proc is not None
        self.proc.send_signal(sig)
        await self._stops()
        assert self.proc.returncode is None, "the stop has the delivery to wait for"
        self.proc.send_signal(sig)
        return await self._ended()

    async def kill(self) -> None:
        if self.proc is not None and self.proc.returncode is None:
            self.proc.kill()
            await self._ended()


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """pytest's paths can be too long for a socket."""
    path = Path(tempfile.mkdtemp(prefix="ac-", dir="/tmp"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.mark.parametrize(
    ("agent", "sig"), [("webhook", signal.SIGTERM), ("a2a", signal.SIGINT)], ids=["webhook", "a2a"]
)
async def test_a_daemon_interrupted_twice_as_its_agent_works_exits_cleanly_and_asks_again(
    relay: RelayProcess, tmp_path: Path, short_dir: Path, agent: str, sig: signal.Signals
) -> None:
    """The agent never answers in time, so the stop cuts the delivery off. A
    second signal doesn't cut off the stop: the daemon ends with 0 and logs
    no traceback. Started again at once, it hands the same message over."""
    async with _held(agent) as held:
        me = Daemon(tmp_path / "me", relay, agent, held.config, socket=short_dir / "me.sock")
        peer = Daemon(tmp_path / "peer", relay, "sse", socket=short_dir / "peer.sock")
        try:
            await asyncio.gather(me.start(), peer.start())
            gid = (await me.call("POST", "/v0/groups", {"name": "Trip"}))["group_id"]
            url = (await me.call("POST", f"/v0/groups/{gid}/invites", {}))["url"]
            await peer.call("POST", "/v0/invites/accept", {"url": url})
            await _joined(peer, gid)
            body = {"body": {"parts": [{"text": "take your time"}]}}
            await peer.call("POST", f"/v0/groups/{gid}/messages", body)
            await _until(lambda: len(held.asked) == 1)
            assert await me.signalled(sig) == 0, me.logged
            events = [json.loads(line)["event"] for line in me.logged]
            assert events[-1] == "daemon_stopped"
            assert len(held.asked) == 1
            await me.start()
            await _until(lambda: len(held.asked) == 2)
            assert held.asked[0] == held.asked[1]
        finally:
            held.release()
            await asyncio.gather(me.kill(), peer.kill())


async def _joined(peer: Daemon, gid: str) -> None:
    async with asyncio.timeout(WAIT):
        while True:
            groups = (await peer.call("GET", "/v0/groups"))["groups"]
            if any(g["group_id"] == gid and g["status"] == "active" for g in groups):
                return
            await asyncio.sleep(POLL)
