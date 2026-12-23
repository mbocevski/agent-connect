"""An embedded agent killed (SIGKILL) after a handler finished and before the
runtime heard of it: the runtime hands the message or the event over again
after the restart, and user code doesn't get it twice. The agent runs in a
process of its own, on the system's clock (``killed_agent``)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import sys
from collections.abc import AsyncGenerator, Callable
from pathlib import Path
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster

# The peers; the agent here is always embedded.
pytestmark = pytest.mark.hosts("daemon")


class Agent:
    """One run of the agent's process and the lines it said."""

    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self.process = process
        self.lines: list[list[str]] = []
        self._more = asyncio.Condition()

    def of(self, kind: str) -> list[str]:
        """The ids (for ``ready``, the identity) said for ``kind``."""
        return [line[1] for line in self.lines if line[0] == kind]

    async def read(self) -> None:
        assert self.process.stdout is not None
        while line := await self.process.stdout.readline():
            async with self._more:
                self.lines.append(json.loads(line))
                self._more.notify_all()

    async def until(self, predicate: Callable[[], bool]) -> None:
        async with asyncio.timeout(WAIT), self._more:
            await self._more.wait_for(predicate)


@contextlib.asynccontextmanager
async def running(
    cluster: Cluster, home: Path, die: str, *invite: str, stderr: int | None = None
) -> AsyncGenerator[Agent]:
    config = home / "config.toml"
    config.write_text(
        f'[relay]\nurl = "{cluster.relay.ws_url}"\nhost = "{cluster.relay.host}"\n'
        '[daemon]\nkeystore = "file"\n',
        encoding="utf-8",
    )
    args = (die, str(config), str(home / "agent"), *invite)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "agentconnect_harness.killed_agent",
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=stderr,
    )
    agent = Agent(process)
    reading = asyncio.ensure_future(agent.read())
    try:
        yield agent
        # Killed by itself, or told to stop: not both.
        if die == "never":
            process.send_signal(signal.SIGTERM)
        code = await asyncio.wait_for(process.wait(), WAIT)
        assert code == (0 if die == "never" else -signal.SIGKILL)
        await asyncio.wait_for(reading, WAIT)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
        await reading


async def test_a_kill_after_a_handler_hands_nothing_to_user_code_twice(
    cluster: Cluster, sockdir: Path
) -> None:
    a = await cluster.node("a")
    gid = await a.create_group("Ops", "")
    await a.idle()
    url = (await a.create_invite(gid))["url"]

    async with running(cluster, sockdir, "message", url) as first:
        await first.until(lambda: bool(first.of("ready")))
        (me,) = first.of("ready")
        await a.wait(lambda: me in str(a.group_info(gid)))
        await a.send(gid, {"text": "once"})
    (once,) = first.of("message")
    # Sent while the agent is down: it waits at the relay.
    await a.send(gid, {"text": "while you were away"})
    await a.idle()

    async with running(cluster, sockdir, "never") as second:
        await second.until(lambda: once in second.of("repeat") and bool(second.of("message")))
    messages = [line[2] for line in first.lines + second.lines if line[0] == "message"]
    assert messages == ["once", "while you were away"]

    # The same for an event: a third member joins.
    async with running(cluster, sockdir, "event") as third:
        await third.until(lambda: bool(third.of("ready")))
        c = await cluster.node("c")
        await c.accept_invite((await a.create_invite(gid))["url"])
    event = third.of("event")[-1]

    async with running(cluster, sockdir, "never") as fourth:
        await fourth.until(lambda: event in fourth.of("repeat"))
    runs = (first, second, third, fourth)
    assert [e for run in runs for e in run.of("event")].count(event) == 1
    assert [m for run in runs for m in run.of("message")].count(once) == 1


async def test_the_runtime_logs_to_the_agents_stderr(cluster: Cluster, sockdir: Path) -> None:
    """The node's log lines reach the agent's process, without any call of
    the agent's own."""
    async with running(cluster, sockdir, "never", stderr=asyncio.subprocess.PIPE) as agent:
        err = agent.process.stderr
        assert err is not None

        async def started() -> dict[str, Any]:
            async for line in err:
                if line.startswith(b"{") and (got := json.loads(line))["event"] == "daemon_started":
                    return got
            raise EOFError

        record = await asyncio.wait_for(started(), WAIT)
    assert (record["logger"], record["level"]) == ("agentconnect.node", "info")
