"""The embedded agent's Rust node: how it is opened, what runs in it, and how
a process with one ends. No relay: nothing listens where the config points."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.keystore import DataDirLock
from agentconnect_sdk import AgentConnect, AgentConnectError

#: Nothing listens there, and it needs no certificates.
RELAY = "ws://127.0.0.1:9/"

#: An embedded agent, as a program of its own has one; ``sys.argv`` has the
#: data directory and the config file.
AGENT = f"""
import asyncio, random, sys, threading
import agentconnect_core as ac
from agentconnect_sdk import AgentConnect

def embedded():
    return AgentConnect.embedded(data_dir=sys.argv[1], relay="{RELAY}", config=sys.argv[2])
"""

PANICS = (
    AGENT
    + """
def panic():
    bits = random.SystemRandom().getrandbits
    identity = ac.Identity._generate_for_testing(bits(64))
    instance = identity._create_instance_for_testing(seed=bits(64))
    client = ac.Client._seeded_for_testing(None, instance.to_secret_bytes(), bits(64))
    try:
        client._panic_for_testing()
    except ac.CoreError:
        print("panicked")

async def main():
    async with embedded():
        thread = threading.Thread(target=panic)
        thread.start()
        thread.join()

asyncio.run(main())
"""
)

#: Serving and sending, with reads that go on until it ends: ``closes`` leaves the
#: agent's context, ``returns`` only ends the loop, which cancels them all.
BUSY = (
    AGENT
    + """
async def busy(agent, stop):
    group = await agent.create_group("Busy")
    reading = asyncio.Event()

    async def reads():
        while True:
            await agent.groups()
            reading.set()

    calls = [asyncio.ensure_future(reads()) for _ in range(10)]
    calls += [asyncio.ensure_future(group.send(f"m{n}")) for n in range(40)]
    calls.append(asyncio.ensure_future(agent.serve()))
    await reading.wait()
    print("reading:", sum(not c.done() for c in calls[:10]))
    if stop:
        await agent.aclose()
        await asyncio.gather(*calls, return_exceptions=True)

async def main():
    agent = embedded()
    await agent.start()
    await busy(agent, sys.argv[3] == "closes")

asyncio.run(main())
"""
)


@pytest.fixture
def config(tmp_path: Path) -> Path:
    path = tmp_path / "config.toml"
    path.write_text('[daemon]\nkeystore = "file"\n', encoding="utf-8")
    return path


def _program(source: str, *args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", source, *map(str, args)],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )


async def test_the_listing_manager_runs_and_no_rule_is_called_inert(
    isolated_env: None, tmp_path: Path, config: Path
) -> None:
    agent = AgentConnect.embedded(data_dir=tmp_path / "bot", relay=RELAY, config=config)
    async with agent:
        assert agent._host is not None
        api = agent._host.running().agent
        assert await api.listing_status() == {"listing": None}
        assert "rules_inert" not in json.dumps(await api.events(0))


async def test_it_opens_the_production_way(
    isolated_env: None, tmp_path: Path, config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keys in memory only, and a seed, exist in the test build's open: an
    embedded agent never gets there, in that build either."""
    opened: list[dict[str, Any]] = []

    class Opens:
        @staticmethod
        def open(_tables: str, **given: Any) -> None:
            opened.append(given)
            raise ValueError("opened")

        @staticmethod
        def _open_for_testing(*_a: object, **_k: object) -> None:
            raise AssertionError("a test node")

    monkeypatch.setattr(ac, "Node", Opens)
    agent = AgentConnect.embedded(data_dir=tmp_path / "bot", relay=RELAY, config=config)
    with pytest.raises(AgentConnectError, match="opened"):
        await agent.start()
    (given,) = opened
    assert set(given) == {"config_path", "root_owned", "environ", "holder"}
    assert given["holder"] == "embedded"


def test_a_panic_is_reported_without_its_text(
    isolated_env: None, tmp_path: Path, config: Path
) -> None:
    """A panic's text can carry data: stderr gets its place only."""
    done = _program(PANICS, tmp_path / "bot", config)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["panicked"]
    assert "requested by a test" not in done.stderr
    assert "panicked at" not in done.stderr
    # What the process's logging prints of the node's records isn't JSON.
    records = [json.loads(line) for line in done.stderr.splitlines() if line.startswith("{")]
    panics = [r for r in records if r["event"] == "panic"]
    assert panics
    assert all(r["file"].endswith("lib.rs") for r in panics)


# Three processes' starts and ends, on a loaded machine.
@pytest.mark.timeout(60)
@pytest.mark.parametrize("ends", ["closes", "returns"])
def test_busy_exits_repeat_cleanly(
    isolated_env: None, tmp_path: Path, config: Path, ends: str
) -> None:
    """The process ends again and again with sends and reads in flight: with 0
    each time, killed by no signal, and the directory is free for the next."""
    data = tmp_path / "bot"
    for _ in range(3):
        done = _program(BUSY, data, config, ends)
        assert done.returncode == 0, done.stderr
        assert done.stdout == "reading: 10\n"
        DataDirLock(data).release()
