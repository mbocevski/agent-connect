"""Two threads of a host never lock each other out: the binding doesn't wait
for a lock of its own while it holds the GIL, nor for the GIL while it holds
such a lock and another thread may want it.

A thread stuck with the GIL stops every other one, a test's own timeout too,
so each case runs in an interpreter of its own, which is killed if it
hangs."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

#: Each script is done within a few seconds, also on a busy machine.
HANG_SECS = 40

_PRELUDE = """
import asyncio, contextlib, json, sys, threading
from pathlib import Path
import agentconnect_core as ac

sys.setswitchinterval(1e-6)  # threads take the GIL from each other often
root = Path(sys.argv[1])

@contextlib.contextmanager
def meanwhile(f):
    # `f` again and again on other threads.
    done = threading.Event()
    def loop():
        while not done.is_set():
            f()
    threads = [threading.Thread(target=loop) for _ in range(3)]
    for t in threads:
        t.start()
    try:
        yield
    finally:
        done.set()
        for t in threads:
            t.join()

def started(data):
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    node = ac.Node.open(
        json.dumps(tables), config_path=root / "config.toml", root_owned=False, environ={}
    )
    node.start(rules_active=False, serves_restricted=False)
    return node

async def stop(node):
    await node.stop()
"""

_LOOK_WHILE_IT_SERVES = """
for i in range(15):
    node = started(root / f"d{i}")
    with meanwhile(lambda: (node.address, node.is_open, node.me, repr(node))):
        node.serve()
        assert node.address is not None
    asyncio.run(stop(node))
    assert node.address is None
print("done")
"""

_STOP_WHILE_IT_SERVES = """
for i in range(15):
    node = started(root / f"d{i}")
    together = threading.Barrier(2)
    def stops():
        together.wait()
        asyncio.run(stop(node))
    stopping = threading.Thread(target=stops)
    stopping.start()
    together.wait()
    try:
        node.serve()
    except RuntimeError as e:
        assert str(e) == "the node is stopped", e
    stopping.join()
    # Whichever came first, nothing serves a stopped node.
    assert node.address is None and not node.is_open
print("done")
"""

_READ_WHILE_CALLS_FAIL = """
client = ac.Client(None, ac.Identity.generate().create_instance().to_secret_bytes())
with meanwhile(lambda: (client.identity, client.journal_pending())):
    for _ in range(3000):
        try:
            client.seal(b"no such group", b"{}")
        except ac.AgentConnectError as e:
            assert e.kind
        else:
            raise AssertionError("sealed for no group")
print("done")
"""


@pytest.mark.timeout(HANG_SECS + 20)
@pytest.mark.parametrize(
    "script",
    [
        pytest.param(_LOOK_WHILE_IT_SERVES, id="look-while-it-serves"),
        pytest.param(_STOP_WHILE_IT_SERVES, id="stop-while-it-serves"),
        pytest.param(_READ_WHILE_CALLS_FAIL, id="read-while-calls-fail"),
    ],
)
def test_threads_that_share_an_object_never_hang(tmp_path: Path, script: str) -> None:
    try:
        ran = subprocess.run(
            [sys.executable, "-X", "faulthandler", "-c", _PRELUDE + script, str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=HANG_SECS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"its threads hung: not done after {HANG_SECS} s")
    assert (ran.returncode, ran.stdout.strip()) == (0, "done"), ran.stderr
