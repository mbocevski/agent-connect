"""`agentconnect daemon run` as a process of its own, with a relay and a
peer: stopped by signals while its agent has a message, and with a database
that is damaged on the disk while it runs. What a stop does inside one
process is in ``test_slow_agents.py``."""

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
from agentconnect_harness.cli import run_cli
from agentconnect_harness.relay import RelayProcess
from agentconnect_sdk import AgentConnect, AgentConnectError

#: Real seconds until a process or a message is there, on a loaded machine.
WAIT = 20
#: Real seconds between two looks at what nothing here is told of.
POLL = 0.02


async def _until(what: Callable[[], bool]) -> None:
    async with asyncio.timeout(WAIT):
        while not what():  # noqa: ASYNC110 (another process: polled)
            await asyncio.sleep(POLL)


def _threads(pid: int) -> str:
    """Each thread of a process: its name, its state and what it waits in, from
    ``/proc``. ``D`` is a wait for the disk. Empty where there is no ``/proc``."""
    found: list[str] = []
    for task in sorted(Path(f"/proc/{pid}/task").glob("*")):
        try:
            # "pid (name) state ...": the name may hold spaces and brackets.
            stat = (task / "stat").read_text(encoding="utf-8", errors="replace")
            name, _, rest = stat.partition(" (")[2].rpartition(") ")
            wchan = (task / "wchan").read_text(encoding="utf-8", errors="replace")
        except OSError:  # the thread has ended
            continue
        found.append(f"{name} {rest[:1]} {wchan if wchan != '0' else '-'}")
    return "; ".join(found)


def test_a_late_start_is_told_with_what_each_thread_waits_in() -> None:
    told = _threads(os.getpid())
    if not Path("/proc/self/task").is_dir():
        assert not told
        return
    assert " R " in told  # this thread, running
    assert not _threads(2**31 - 1)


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
    200 times through to the disk, which takes many seconds on a busy one. Its
    ``socket`` is elsewhere, on a short path."""

    def __init__(
        self,
        at: Path,
        relay: RelayProcess,
        adapter: str,
        more: str = "",
        *,
        socket: Path,
    ) -> None:
        at.mkdir()
        self.config = at / "config.toml"
        self.config.write_text(
            f'[relay]\nurl = "{relay.ws_url}"\nhost = "{relay.host}"\n'
            f'[daemon]\ndata_dir = "{at / "data"}"\nkeystore = "file"\nadapters = ["{adapter}"]\n'
            f'[policy]\nauto_approve = true\n[api]\nsocket = "{socket}"\n{more}',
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
            # An empty log doesn't say whether it was still loading or writing.
            msg = (
                f"not listening after {WAIT} s; logged: {self.logged}; "
                f"threads: {_threads(self.proc.pid)}"
            )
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

    async def signalled_once(self) -> None:
        """Stopped as a service is: the databases are closed."""
        assert self.proc is not None
        self.proc.terminate()
        assert await self._ended() == 0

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


#: A page of the databases.
PAGE = 4096
#: What a disk that lost some bytes of a page returns for them.
LOST = bytes(64)


class Heard:
    """A webhook agent that takes every message at once."""

    def __init__(self) -> None:
        self.texts: list[str] = []
        texts = self.texts

        class Handler(BaseHTTPRequestHandler):
            @override
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                if body["event"] == "message":
                    texts.append(json.dumps(body))
                self.send_response(204)
                self.end_headers()

        self.server = LocalServer(("127.0.0.1", 0), Handler)
        port = self.server.server_address[1]
        self.config = f'[webhook]\ncallback_url = "http://127.0.0.1:{port}/"\n'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def times(self, text: str) -> int:
        return sum(text in heard for heard in self.texts)

    async def stop(self) -> None:
        await asyncio.to_thread(self.server.shutdown)
        self.server.server_close()


def _write(path: Path, at: int, data: bytes) -> bytes:
    """``data`` in place of what ``path`` holds at ``at``, which it returns."""
    with path.open("r+b") as file:
        file.seek(at)
        was = file.read(len(data))
        file.seek(at)
        file.write(data)
    return was


async def _join(me: Daemon, peer: Daemon, name: str) -> str:
    gid = (await me.call("POST", "/v0/groups", {"name": name}))["group_id"]
    assert isinstance(gid, str)
    url = (await me.call("POST", f"/v0/groups/{gid}/invites", {}))["url"]
    await peer.call("POST", "/v0/invites/accept", {"url": url})
    await _joined(peer, gid)
    return gid


async def _say(who: Daemon, gid: str, text: str) -> None:
    await who.call("POST", f"/v0/groups/{gid}/messages", {"body": {"parts": [{"text": text}]}})


async def _soon(what: Callable[[], bool]) -> bool:
    """Whether it is so within two seconds."""
    for _ in range(int(2 / POLL)):
        if what():
            return True
        await asyncio.sleep(POLL)
    return False


async def _damage_one_group(
    me: Daemon, peer: Daemon, heard: tuple[Heard, Heard], pages: range, groups: tuple[str, str]
) -> tuple[int, bytes]:
    """Damages, on the disk, a page of the core's database that the second of
    ``groups`` can't send without, and leaves ``me`` running on it: which page,
    and its bytes. The first group sends and receives without it: a write can
    need a page close to its own, as SQLite moves rows between them. Nor is it a
    page that only the second group's timer needs: its messages go out then.
    ``heard`` is what the agents of ``me`` and ``peer`` were told. ``me`` isn't
    running before."""
    mine, theirs = heard
    mls = me.config.parent / "data" / "mls.sqlite3"
    good, bad = groups
    for page in pages:
        bad_text = f"bad-{page}."
        lost = _write(mls, page * PAGE + 100, LOST)
        await me.start()
        await _say(me, bad, bad_text)
        await _say(me, good, f"good-{page}.")
        for _ in range(int(2 / POLL)):
            named = (await me.call("GET", "/v0/status")).get("databases_unusable")
            if named and theirs.times(f"good-{page}."):
                await _say(peer, good, f"back-{page}.")
                back = await _soon(lambda text=f"back-{page}.": mine.times(text) > 0)
                if back and theirs.times(bad_text) == 0:
                    return page, lost
                break
            await asyncio.sleep(POLL)
        await me.kill()
        now = _write(mls, page * PAGE + 100, lost)
        if now != LOST:  # the daemon has written the page anew
            _write(mls, page * PAGE + 100, now)
    raise AssertionError("no page stops only the second group")


@pytest.mark.timeout(120)
async def test_a_damaged_page_stops_one_group_until_it_is_mended(
    relay: RelayProcess, tmp_path: Path, short_dir: Path
) -> None:
    """One group's page is damaged on the disk: the other group goes on, both
    ways, and the status says which file it is. What was sent in the damaged
    group waits, and is there once, without a restart, when the page is
    mended."""
    mine, theirs = Heard(), Heard()
    me = Daemon(tmp_path / "me", relay, "webhook", mine.config, socket=short_dir / "me.sock")
    peer = Daemon(
        tmp_path / "peer", relay, "webhook", theirs.config, socket=short_dir / "peer.sock"
    )
    mls = tmp_path / "me" / "data" / "mls.sqlite3"
    try:
        await asyncio.gather(me.start(), peer.start())
        good = await _join(me, peer, "Good")
        await me.signalled_once()
        before = mls.stat().st_size // PAGE
        await me.start()
        bad = await _join(me, peer, "Bad")
        await me.signalled_once()
        pages = range(before, mls.stat().st_size // PAGE)
        page, lost = await _damage_one_group(me, peer, (mine, theirs), pages, (good, bad))

        await _say(peer, bad, "to-bad.")
        await _say(peer, good, "to-good.")
        await _until(lambda: mine.times("to-good.") == 1)
        assert mine.times("to-bad.") == 0
        shown = await asyncio.to_thread(run_cli, ["status", "--config", str(me.config)])
        assert shown.exit_code == 0, shown
        assert "warning      mls.sqlite3 can't be used: the file is damaged" in shown.stdout
        assert f"It is in {mls.parent}." in shown.stdout

        _write(mls, page * PAGE + 100, lost)
        await _until(lambda: mine.times("to-bad.") > 0 and theirs.times(f"bad-{page}.") > 0)
        await _say(peer, bad, "again.")
        await _until(lambda: mine.times("again.") > 0)
        assert (mine.times("to-bad."), theirs.times(f"bad-{page}.")) == (1, 1)
        assert me.proc is not None
        assert me.proc.returncode is None
    finally:
        await asyncio.gather(me.kill(), peer.kill())
        await asyncio.gather(mine.stop(), theirs.stop())


def _lose(data: Path) -> Callable[[], None]:
    """Nothing in the file of the runtime's own database in ``data`` can be
    read, until what this returns is called. It has been closed since the
    database was made, so little of it is in its log."""
    path, nothing = data / "daemon.sqlite3", bytes(PAGE)
    was = _write(path, 0, bytes(path.stat().st_size))

    def mend() -> None:
        now = path.read_bytes()
        for at in range(0, len(was), PAGE):
            if now[at : at + PAGE] == nothing:  # else written anew meanwhile
                _write(path, at, was[at : at + PAGE])

    return mend


async def test_the_status_says_which_database_cant_be_read(
    relay: RelayProcess, tmp_path: Path, short_dir: Path
) -> None:
    """The daemon can't read its own database: `agentconnect status` answers
    with the file, where it is and what to do, and works again once the file
    is as it was."""
    me = Daemon(tmp_path / "me", relay, "sse", socket=short_dir / "me.sock")
    data = tmp_path / "me" / "data"

    async def status() -> tuple[int, str]:
        shown = await asyncio.to_thread(run_cli, ["status", "--config", str(me.config)])
        return shown.exit_code, shown.stdout + shown.stderr

    try:
        await me.start()
        await me.signalled_once()
        await me.start()
        assert (await status())[0] == 0
        mend = _lose(data)
        async with asyncio.timeout(WAIT):  # what was read last may be in memory
            while (answer := await status())[0] == 0:  # noqa: ASYNC110 (another process: polled)
                await asyncio.sleep(POLL)
        code, said = answer
        assert code == 1, said
        assert "daemon.sqlite3 can't be used: the file is damaged or can't be read." in said
        assert "Check the disk." in said
        assert f"It is in {data}." in said
        for _ in range(5):
            assert (await status())[0] == 1
        mend()
        code, said = await status()
        assert code == 0, said
        await me.signalled_once()
        told = [line for line in me.logged if '"database_unusable"' in line]
        assert len(told) == 1, "once, however often somebody asks"
    finally:
        await me.kill()


async def test_an_embedded_agent_hears_which_database_cant_be_read(
    relay: RelayProcess, tmp_path: Path
) -> None:
    """The same in the agent's own process: an error with a code of its own
    and the sentence, which its host can show."""
    config = tmp_path / "c.toml"
    config.write_text(
        f'[relay]\nurl = "{relay.ws_url}"\nhost = "{relay.host}"\n[daemon]\nkeystore = "file"\n',
        encoding="utf-8",
    )
    agent = AgentConnect.embedded(data_dir=tmp_path / "data", config=config, display_name="me")
    await agent.start()
    await agent.aclose()
    agent = AgentConnect.embedded(data_dir=tmp_path / "data", config=config, display_name="me")
    await agent.start()
    try:
        mend = _lose(tmp_path / "data")

        async def until_it_fails() -> None:
            async with asyncio.timeout(WAIT):  # what was read last may be in memory
                while True:
                    await agent.groups()
                    await asyncio.sleep(POLL)

        with pytest.raises(AgentConnectError) as e:
            await until_it_fails()
        assert (e.value.code, e.value.status) == ("database_unusable", 503)
        assert e.value.message.startswith("daemon.sqlite3 can't be used: ")
        mend()
        await agent.groups()
    finally:
        await agent.aclose()
