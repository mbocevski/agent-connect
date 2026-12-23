"""Signals to `agentconnect daemon run`, a process of its own, while it starts
and while it stops."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

#: ``agentconnect daemon run`` that gets a signal as its start ends.
AT_THE_START = """
import asyncio, os, signal
from agentconnect.cli import app
from agentconnect.runtime import NodeRuntime

start = NodeRuntime.start

async def start_signalled(self):
    await start(self)
    os.kill(os.getpid(), signal.{sig})
    await asyncio.sleep(0)

NodeRuntime.start = start_signalled
app()
"""

#: ``agentconnect daemon run`` that gets a signal once it runs, and another as
#: its stop begins.
AT_THE_STOP = """
import asyncio, os, signal
from agentconnect.cli import app
from agentconnect.runtime import NodeRuntime

start, stop = NodeRuntime.start, NodeRuntime.stop

def signal_now():
    os.kill(os.getpid(), signal.{sig})

async def start_then_signalled(self):
    await start(self)
    asyncio.get_running_loop().call_soon(signal_now)

async def stop_signalled(self, **kw):
    # Not again as the loop ends, which stops what a host left open.
    if not self._stopped:
        signal_now()
        await asyncio.sleep(0)
    await stop(self, **kw)

NodeRuntime.start, NodeRuntime.stop = start_then_signalled, stop_signalled
app()
"""

#: ``agentconnect daemon run`` that gets a signal once it runs, and another
#: when it has stopped and only the process is still to end.
AT_THE_END = """
import asyncio, atexit, os, signal
from agentconnect.cli import app
from agentconnect.runtime import NodeRuntime

start = NodeRuntime.start

def signal_now():
    os.kill(os.getpid(), signal.{sig})

async def start_then_signalled(self):
    await start(self)
    asyncio.get_running_loop().call_soon(signal_now)

NodeRuntime.start = start_then_signalled
atexit.register(signal_now)
app()
"""


@pytest.mark.parametrize("sig", ["SIGTERM", "SIGINT"])
@pytest.mark.parametrize(
    "script", [AT_THE_START, AT_THE_STOP, AT_THE_END], ids=["start", "stop", "end"]
)
def test_a_signal_while_it_starts_stops_or_ends_leaves_a_clean_exit(
    tmp_path: Path, script: str, sig: str
) -> None:
    config = tmp_path / "config.toml"
    # The socket is under /tmp: pytest's paths can be too long for one.
    with tempfile.TemporaryDirectory(prefix="ac-", dir="/tmp") as short:
        config.write_text(
            '[relay]\nurl = "ws://127.0.0.1:9/"\n'
            f'[daemon]\ndata_dir = "{tmp_path / "data"}"\nkeystore = "file"\n'
            f'[api]\nsocket = "{Path(short) / "api.sock"}"\n',
            encoding="utf-8",
        )
        done = subprocess.run(
            [
                sys.executable,
                "-c",
                script.format(sig=sig),
                "daemon",
                "run",
                "--config",
                str(config),
            ],
            env={k: v for k, v in os.environ.items() if not k.startswith("AC_")},
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
    assert done.returncode == 0, done.stderr
    logged = [json.loads(line)["event"] for line in done.stderr.splitlines()]
    assert "daemon_started" in logged
    assert logged[-1] == "daemon_stopped"
