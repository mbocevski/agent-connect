"""Signals to `agentconnect daemon run`, a process of its own, while it starts
and while it stops."""

from __future__ import annotations

import contextlib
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


#: ``agentconnect daemon run`` whose log is still behind when the daemon has stopped.
SLOW_LOG = """
import asyncio, os, signal, time
from agentconnect import log
from agentconnect.cli import app
from agentconnect.runtime import NodeRuntime

get, start = log.get, NodeRuntime.start

class Slow:
    def __init__(self, logger):
        self._logger = logger

    def __getattr__(self, level):
        def write(event, **fields):
            if event == "daemon_started":
                time.sleep(0.3)
            getattr(self._logger, level)(event, **fields)
        return write

async def start_then_signalled(self):
    await start(self)
    os.kill(os.getpid(), signal.{sig})

log.get = lambda name: Slow(get(name)) if name == "agentconnect.node" else get(name)
NodeRuntime.start = start_then_signalled
app()
"""


#: ``agentconnect daemon run`` that says on stdout whether it was told that the
#: log's last line is through, and ends there: Python's own exit writes to the
#: log's stream again.
LOG_OUT_OF_REACH = """
import os, signal
from agentconnect import log
from agentconnect.cli import app
from agentconnect.runtime import NodeRuntime

start, wait = NodeRuntime.start, log.wait_for_last_line

async def start_then_signalled(self):
    await start(self)
    os.kill(os.getpid(), signal.SIGTERM)

def wait_then_end():
    wait()
    print("told" if log._node_stopped.is_set() else "gave up", flush=True)
    os._exit(0)

NodeRuntime.start = start_then_signalled
log.wait_for_last_line = wait_then_end
app()
"""


@pytest.mark.parametrize(
    ("closed", "said"), [(True, "told"), (False, "gave up")], ids=["closed", "nobody-reads"]
)
def test_a_log_that_cant_be_written_doesnt_hold_the_end(
    tmp_path: Path, closed: bool, said: str
) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[relay]\nurl = "ws://127.0.0.1:9/"\n'
        f'[daemon]\ndata_dir = "{tmp_path / "data"}"\nkeystore = "file"\n',
        encoding="utf-8",
    )
    reader, writer = os.pipe()
    try:
        if closed:
            os.close(reader)
        else:  # full, so that every write waits
            os.set_blocking(writer, False)
            with contextlib.suppress(BlockingIOError):
                while True:
                    os.write(writer, b"x")
            os.set_blocking(writer, True)
        done = subprocess.run(
            [sys.executable, "-c", LOG_OUT_OF_REACH, "daemon", "run", "--config", str(config)],
            env={k: v for k, v in os.environ.items() if not k.startswith("AC_")},
            text=True,
            stdout=subprocess.PIPE,
            stderr=writer,
            timeout=60,
            check=False,
        )
    finally:
        os.close(writer)
        if not closed:
            os.close(reader)
    assert done.stdout.strip() == said


@pytest.mark.parametrize("sig", ["SIGTERM", "SIGINT"])
@pytest.mark.parametrize(
    "script",
    [AT_THE_START, AT_THE_STOP, AT_THE_END, SLOW_LOG],
    ids=["start", "stop", "end", "slow-log"],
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
