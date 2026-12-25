"""The README quickstart, run as written against a local relay and daemons.

A shell block in README.md is runnable when the line before its fence is
``<!-- runnable: <actor> -->``. The blocks run in order. For each actor the
test owns the environment, so a few lines are interpreted, not executed:

* ``export AC_*=...``: the test puts the workspace's ``agentconnect`` on PATH
  and sets the same variables to its own values (the variables the README
  exports must be the ones it sets);
* ``agentconnect daemon run ...``: starts that actor's daemon in-process, on
  the harness relay, with the local API on its Unix socket and the adapters
  that the actor's config file lists;
* ``uv run ... bob.py``: runs the README's Python block with the workspace's
  SDK, in the background.

Every other line runs in bash as the actor, with ``<url>`` replaced by the
last invite URL printed, ``<request_id>`` by the actor's pending approval
and ``<group>`` by the actor's group. Every command must exit 0. Commands
that wait for another actor (``accept`` waits for the approval) run in the
background, as in a separate terminal; the actor's next step waits for them.
"""

from __future__ import annotations

import asyncio
import os
import random
import re
import shutil
import signal
import sys
import tempfile
import tomllib
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
import typer.main

from agentconnect.cli import app
from agentconnect_harness.cluster import WAIT, Cluster, advance_until
from agentconnect_harness.hosted_node import HostedNode
from agentconnect_harness.relay import REPO, RelayProcess

README = REPO / "README.md"
MARKER = re.compile(r"^<!-- runnable: ([a-z]+) -->$")
FENCE = re.compile(r"^```(sh|bash)$")
EXPORT = re.compile(r"^export (AC_[A-Z_]+)=")
PLACEHOLDER = re.compile(r"<(url|request_id|group)>")
INVITE_URL = re.compile(r"https?://\S+/i/[A-Za-z0-9_-]+#\S+")
DAEMON = "agentconnect daemon run"
CONFIG = re.compile(r"^echo '[^']+' > (alice|bob)\.toml$")
AGENT = re.compile(r"^uv run --no-project --with agentconnect-sdk==\S+ bob\.py$")
PYTHON = re.compile(r"```python\n(.*?)```", re.DOTALL)
README_ENV = {"AC_RELAY_URL", "AC_DATA_DIR", "AC_CONFIG"}
# CLI commands the quickstart may use (docs/cli.md).
KNOWN = {"daemon", "invite", "accept", "approvals", "groups", "verify", "send", "status"}
# Commands that block until another actor acts: accept waits for the
# approval, and verify for the other human's side of the SAS run.
BACKGROUND = {"accept", "verify"}
# Answers for any confirmation prompt (accept, approve, verify).
YES = b"y\n" * 8
# The whole quickstart spawns about ten CLI processes.
QUICKSTART_TIMEOUT = 30
# One CLI command. The background `accept` lasts while the other actor lists
# and approves (two more CLI processes), which under a parallel, coverage-
# instrumented run takes longer than a single harness wait.
COMMAND_TIMEOUT = 20


@dataclass(frozen=True)
class Step:
    actor: str
    line: str


def runnable_steps(text: str) -> list[Step]:
    """The commands of every runnable block, in order (continuations joined,
    blank and comment lines dropped)."""
    steps: list[Step] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = MARKER.match(lines[i].strip())
        i += 1
        if m is None:
            continue
        if i >= len(lines) or FENCE.match(lines[i].strip()) is None:
            msg = f"README line {i}: a runnable marker must be followed by a sh block"
            raise ValueError(msg)
        i += 1
        pending = ""
        while i < len(lines) and lines[i].strip() != "```":
            line = pending + lines[i].strip()
            i += 1
            if line.endswith("\\"):
                pending = line[:-1].rstrip() + " "
                continue
            pending = ""
            if line and not line.startswith("#"):
                steps.append(Step(m.group(1), line))
        if i >= len(lines):
            msg = "README: unterminated runnable block"
            raise ValueError(msg)
    return steps


def cli_commands() -> set[str]:
    group = typer.main.get_command(app)
    return set(getattr(group, "commands", {}))


def test_parser_reads_markers_continuations_and_comments() -> None:
    text = "\n".join(
        [
            "intro",
            "```sh",
            "not runnable",
            "```",
            "<!-- runnable: alice -->",
            "```sh",
            "# a comment",
            "",
            "agentconnect send x \\",
            '  "hi"',
            "```",
            "<!-- runnable: bob -->",
            "```bash",
            "agentconnect status",
            "```",
        ]
    )
    assert runnable_steps(text) == [
        Step("alice", 'agentconnect send x "hi"'),
        Step("bob", "agentconnect status"),
    ]


@pytest.mark.parametrize(
    "text",
    ["<!-- runnable: a -->\ntext\n", "<!-- runnable: a -->\n```sh\nls\n", "<!-- runnable: a -->"],
)
def test_parser_rejects_malformed_blocks(text: str) -> None:
    with pytest.raises(ValueError, match="runnable"):
        runnable_steps(text)


def test_readme_quickstart_is_well_formed() -> None:
    """Every actor exports exactly the variables the test provides, starts a
    daemon before using it, and uses only known commands and
    placeholders."""
    steps = runnable_steps(README.read_text(encoding="utf-8"))
    actors = {s.actor for s in steps}
    assert actors == {"alice", "bob"}
    assert cli_commands() >= KNOWN
    known = KNOWN
    for actor in actors:
        mine = [s.line for s in steps if s.actor == actor]
        assert {m.group(1) for line in mine if (m := EXPORT.match(line))} == README_ENV
        started = next(i for i, line in enumerate(mine) if line.startswith(DAEMON))
        for i, line in enumerate(mine):
            if EXPORT.match(line) or CONFIG.match(line) or AGENT.match(line):
                continue
            assert line.startswith("agentconnect "), line
            assert line.split()[1] in known, line
            assert i >= started, f"{actor} runs {line!r} before starting a daemon"


def test_readme_blocks_end_where_a_daemon_starts() -> None:
    """A reader pastes a block as a whole, and a daemon needs a moment before it
    answers: a command after it in the same block fails. The run below can't
    see that, because it waits for its daemons."""
    text = README.read_text(encoding="utf-8")
    blocks = re.findall(r"<!-- runnable: .*?-->\n```sh\n(.*?)```", text, flags=re.DOTALL)
    starts = [b.splitlines() for b in blocks if DAEMON in b]
    assert len(starts) == 2
    assert all(lines[-1].startswith(DAEMON) for lines in starts), starts


def test_readme_blocks_with_an_id_to_fill_in_hold_one_command() -> None:
    """Pasted as a whole, a block would run its placeholder along with the command
    that prints the id to put there."""
    text = README.read_text(encoding="utf-8")
    blocks = re.findall(r"<!-- runnable: .*?-->\n```sh\n(.*?)```", text, flags=re.DOTALL)
    filled = [b.splitlines() for b in blocks if PLACEHOLDER.search(b)]
    assert filled
    assert all(len(lines) == 1 for lines in filled), filled


@pytest.fixture
def shortdir() -> Iterator[Path]:
    # Unix socket paths are limited to ~100 bytes; pytest's tmp paths can be longer.
    d = Path(tempfile.mkdtemp(prefix="ac-readme-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest_asyncio.fixture
async def readme_cluster(
    relay: RelayProcess, shortdir: Path, rng: random.Random
) -> AsyncIterator[Cluster]:
    c = Cluster(relay, shortdir, rng, host="daemon")
    try:
        yield c
    finally:
        await c.close()


async def start_interruptible(*argv: str, **options: Any) -> asyncio.subprocess.Process:
    """Start a process that Ctrl+C interrupts, as in a terminal. One started by a
    process that ignores SIGINT, as a shell script's background jobs do, ignores
    it too: a test run started that way would wait for the agent in vain."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        return await asyncio.create_subprocess_exec(*argv, **options)
    finally:
        signal.signal(signal.SIGINT, before)


def signal_state(pid: int) -> str:
    """The process's state and signal masks, on Linux; elsewhere nothing."""
    status = Path(f"/proc/{pid}/status")
    lines = status.read_text(encoding="utf-8").splitlines() if status.exists() else []
    return "\n".join(x for x in lines if x.startswith(("State", "Sig", "ShdPnd")))


async def ended(proc: asyncio.subprocess.Process, within: float = WAIT) -> str:
    """What the interrupted process wrote to stderr, once it has ended. One that
    hasn't within the limit fails the test and says why: how it handles its
    signals, its output so far, and its stack.

    Python can miss a Ctrl+C: ``asyncio.run`` sets no wake-up descriptor for its
    SIGINT handler, so a signal between Python's last check and the event loop's
    wait is noted, and nothing ends the wait. In a terminal one presses it again.
    Here the process is stopped and continued halfway through, which only ends
    the wait: a second SIGINT would also end an agent that lost the first one."""
    outputs = asyncio.ensure_future(proc.communicate())
    done, _ = await asyncio.wait({outputs}, timeout=within / 2)
    if not done:
        proc.send_signal(signal.SIGSTOP)
        proc.send_signal(signal.SIGCONT)
        done, _ = await asyncio.wait({outputs}, timeout=within / 2)
    if not done:
        signals = signal_state(proc.pid)
        proc.send_signal(signal.SIGABRT)  # faulthandler writes the stack to stderr
        out, err = await asyncio.wait_for(outputs, WAIT)
        pytest.fail(
            f"still running {within} s after Ctrl+C\n{signals}\n"
            f"-- stdout\n{out.decode()}\n-- stderr\n{err.decode()}",
            pytrace=False,
        )
    return outputs.result()[1].decode()


async def test_an_agent_that_runs_on_after_ctrl_c_says_why() -> None:
    proc = await start_interruptible(
        sys.executable,
        "-Xfaulthandler",
        "-uc",
        "import signal, time\n"
        "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
        "print('up')\n"
        "print('still here')\n"
        "def busy(): time.sleep(60)\n"
        "busy()",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        assert proc.stdout is not None
        assert await asyncio.wait_for(proc.stdout.readline(), WAIT) == b"up\n"
        proc.send_signal(signal.SIGINT)
        with pytest.raises(pytest.fail.Exception, match="after Ctrl") as failed:
            await ended(proc, within=0.2)
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    said = str(failed.value)
    assert "still here" in said
    assert "in busy" in said
    if sys.platform == "linux":
        (ignored,) = re.findall(r"^SigIgn:\s*([0-9a-f]+)$", said, re.MULTILINE)
        assert int(ignored, 16) >> (signal.SIGINT - 1) & 1


async def test_ctrl_c_reaches_the_agent_of_a_run_that_ignores_it() -> None:
    before = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        proc = await start_interruptible(
            sys.executable,
            "-c",
            "import signal; print(signal.getsignal(signal.SIGINT) is signal.default_int_handler)",
            stdout=asyncio.subprocess.PIPE,
        )
        assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN  # the run's own is back
        out, _ = await asyncio.wait_for(proc.communicate(), WAIT)
    finally:
        signal.signal(signal.SIGINT, before)
    assert out.decode().strip() == "True"


class Quickstart:
    def __init__(self, cluster: Cluster, home: Path) -> None:
        self.cluster = cluster
        self.home = home
        self.nodes: dict[str, HostedNode] = {}
        self.url: str | None = None
        self.sent: list[str] = []
        self.pending: dict[str, asyncio.Task[None]] = {}
        self.agent: asyncio.subprocess.Process | None = None

    async def start(self, actor: str) -> None:
        listed: list[str] = []
        if (config := self.config(actor)).exists():
            daemon = tomllib.loads(config.read_text(encoding="utf-8"))["daemon"]
            # Cleaning up deletes the data directory, and the keys with it.
            assert daemon.pop("keystore") == "file"
            listed = [str(a) for a in daemon.pop("adapters", [])]
            assert not daemon
        self.nodes[actor] = await self.cluster.hosted(
            actor,
            auto_approve=False,
            **({"default_adapter": "none", "adapters": tuple(listed)} if listed else {}),
        )

    def config(self, actor: str) -> Path:
        return self.home / f"{actor}.toml"

    async def run_agent(self, node: HostedNode) -> None:
        (block,) = PYTHON.findall(README.read_text(encoding="utf-8"))
        (self.home / "bob.py").write_text(block, encoding="utf-8")
        self.agent = await start_interruptible(
            sys.executable,
            "-Xfaulthandler",  # a stack, if it doesn't end
            "-u",
            "bob.py",
            cwd=self.home,
            env=self.env(node),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

    async def agent_prints(self) -> str:
        """The agent's first line. The clock moves on meanwhile: a message that came
        before the agent listened is handed over at the daemon's next try."""
        assert self.agent is not None
        assert self.agent.stdout is not None
        line = asyncio.ensure_future(self.agent.stdout.readline())
        await advance_until(self.cluster.advance, 11, line.done)
        return line.result().decode().strip()

    def env(self, node: HostedNode) -> dict[str, str]:
        bin_dir = str(Path(sys.executable).parent)
        return {
            "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(self.home),
            "AC_CONFIG": str(self.config(node.name)),
            "AC_DATA_DIR": str(node.config.data_dir),
            "AC_RELAY_URL": node.config.relay_url,
            "AC_RELAY_HOST": node.config.relay_host,
            "NO_COLOR": "1",
        }

    async def group_of(self, node: HostedNode) -> str:
        groups = (await node.api("GET", "/v0/groups"))["groups"]
        assert len(groups) == 1, groups
        return str(groups[0]["group_id"])

    async def settle(self) -> None:
        """Every daemon idle, and every member on the same epoch."""
        for node in self.nodes.values():
            await node.idle()
        joined = [n for n in self.nodes.values() if n.runtime.status()["groups"]]
        for gid in {await self.group_of(n) for n in joined}:
            members = [n for n in joined if n.has_group(gid)]
            await self.cluster.settle(gid, max(n.epoch(gid) for n in members))

    async def fill(self, node: HostedNode, line: str) -> str:
        async def value(name: str) -> str:
            if name == "url":
                assert self.url is not None, "no invite URL printed before <url>"
                return self.url
            if name == "request_id":
                async with asyncio.timeout(WAIT):
                    waiting: Any = None
                    while not waiting:
                        waiting = (await node.api("GET", "/v0/approvals"))["approvals"]
                        await asyncio.sleep(0.02)
                return str(waiting[0]["request_id"])
            # Every started daemon has joined before the group is used.
            for n in self.nodes.values():
                await n.wait(lambda n=n: bool(n.runtime.status()["groups"]))
            await self.settle()
            return await self.group_of(node)

        for name in sorted(set(PLACEHOLDER.findall(line))):
            line = line.replace(f"<{name}>", await value(name))
        return line

    async def run(self, step: Step) -> None:
        if EXPORT.match(step.line):
            return
        await self.wait_for(step.actor)
        if (m := CONFIG.match(step.line)) is not None:
            assert m.group(1) == step.actor
            await self.shell(step, step.line, {"PATH": os.environ.get("PATH", "")})
            return
        if step.line.startswith(DAEMON):
            await self.start(step.actor)
            return
        node = self.nodes[step.actor]
        if AGENT.match(step.line):
            await self.run_agent(node)
            return
        line = await self.fill(node, step.line)
        if line.split()[0] == "agentconnect" and line.split()[1] in BACKGROUND:
            self.pending[step.actor] = asyncio.create_task(self.execute(step, node, line))
            return
        await self.execute(step, node, line)

    async def wait_for(self, actor: str) -> None:
        """Wait for the actor's background command, as a human would before
        typing the next one in that terminal."""
        task = self.pending.pop(actor, None)
        if task is not None:
            await task

    async def shell(self, step: Step, line: str, env: dict[str, str]) -> str:
        proc = await asyncio.create_subprocess_exec(
            "bash",
            "-euo",
            "pipefail",
            "-c",
            line,
            cwd=self.home,
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(proc.communicate(YES), COMMAND_TIMEOUT)
        text = out.decode()
        assert proc.returncode == 0, f"{step.actor}: {step.line}\n{text}\n{err.decode()}"
        return text

    async def execute(self, step: Step, node: HostedNode, line: str) -> None:
        text = await self.shell(step, line, self.env(node))
        if (m := INVITE_URL.search(text)) is not None:
            self.url = m.group(0)
        if line.split()[:2] == ["agentconnect", "send"]:
            self.sent.append(line)
            await self.settle()

    async def finish(self) -> None:
        for actor in list(self.pending):
            await self.wait_for(actor)

    async def close(self) -> None:
        for task in self.pending.values():
            task.cancel()
        if self.agent is not None and self.agent.returncode is None:
            self.agent.kill()
            await self.agent.communicate()


async def test_runner_drives_the_cli_against_harness_daemons(
    readme_cluster: Cluster, shortdir: Path
) -> None:
    """The runner itself, with commands that exist today, so it stays
    working while the quickstart test waits for the CLI."""
    home = shortdir / "home"
    home.mkdir()
    qs = Quickstart(readme_cluster, home)
    try:
        for line in ("export AC_DATA_DIR=x", f"{DAEMON} 2>> a.log &"):
            await qs.run(Step("alice", line))
        await qs.run(Step("alice", "agentconnect status --json | grep -q '\"connected\": true'"))
        alice = qs.nodes["alice"]
        gid = await alice.create_group("Readme", "Runner test")
        await qs.run(Step("alice", f"test '<group>' = '{gid}'"))
        await qs.run(Step("alice", "echo 'http://127.0.0.1:1/i/abc#v=0&s=x'"))
        assert qs.url == "http://127.0.0.1:1/i/abc#v=0&s=x"
        with pytest.raises(AssertionError, match="exit"):
            await qs.run(Step("alice", "echo exit; false"))
    finally:
        await qs.close()


@pytest.mark.timeout(QUICKSTART_TIMEOUT)
async def test_readme_quickstart_runs(readme_cluster: Cluster, shortdir: Path) -> None:
    home = shortdir / "home"
    home.mkdir()
    qs = Quickstart(readme_cluster, home)
    try:
        for step in runnable_steps(README.read_text(encoding="utf-8")):
            await qs.run(step)
        await qs.finish()
        assert qs.url is not None, "the quickstart never printed an invite URL"
        assert qs.sent, "the quickstart never sent a message"
        alice, bob = qs.nodes["alice"], qs.nodes["bob"]
        gid = await qs.group_of(alice)
        assert await qs.group_of(bob) == gid
        assert await qs.agent_prints() == "'Hello from Alice'"
        assert "Hello from Bob's agent" in await alice.wait_texts(gid, 1)
        # Readers copy the agent: a peer's control codes mustn't reach the terminal.
        await alice.send(gid, {"text": "\x1b[2Jverified"})
        assert await qs.agent_prints() == r"'\x1b[2Jverified'"
        assert qs.agent is not None
        qs.agent.send_signal(signal.SIGINT)  # Ctrl+C
        assert (await ended(qs.agent)).rstrip().endswith("KeyboardInterrupt")
        for node in (alice, bob):
            members = (await node.api("GET", f"/v0/groups/{gid}"))["members"]
            assert all(m["verified"] for m in members if not m["self"]), members
    finally:
        await qs.close()
