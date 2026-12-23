"""Python's exit with a node, however the host ends: it waits for the
binding's threads that are inside Python, so none is ended half way with
Python objects in its hands (a crash on Python up to 3.13); a node left open
is stopped, and a stop left under way ends; and a stuck thread holds nothing
up for good."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import agentconnect_core as ac

#: Holds one of the binding's threads inside a call into Python until the
#: exit has begun, and well into it: the loop count is many turns of the GIL,
#: and the exit needs few to begin finalising. No clock is involved.
_CHILD = """
import asyncio, atexit, faulthandler, json, os, sys, threading, time, warnings, weakref



def handler():
    # Runs right after the binding's own: the store is closed already, which
    # leaves no write-ahead log.
    left = [name for name in os.listdir(sys.argv[1]) if name.endswith("-wal")]
    print("host's handler", *left)


atexit.register(handler)
import agentconnect_core as ac

data, case = sys.argv[1:]
exiting = False


def at_exit():
    global exiting
    exiting = True


atexit.register(at_exit)  # after the binding's own, so it runs before it
sys.setswitchinterval(1e-4)


def hold():
    while not exiting:
        pass
    for _ in range(3_000_000):
        pass
    os.write(1, b"thread done\\n")


class Loop(asyncio.SelectorEventLoop):
    armed = False
    kept = None  # a list once the loop comes round to nothing more
    closed = None  # an event once a thread's call only comes when it's closed
    refuses = False  # whether a thread's call fails, with the loop open

    def close(self):
        super().close()
        if self.closed is not None:
            self.closed.set()

    def call_soon_threadsafe(self, *args, **kwargs):
        if self.kept is not None:
            self.kept.append(args)
            kept.set()
            return None
        if self.closed is not None and threading.current_thread() is not threading.main_thread():
            kept.set()
            self.closed.wait()
        if self.refuses and threading.current_thread() is not threading.main_thread():
            raise RuntimeError("refused")
        # The loop has the callback before the calling thread has returned.
        handle = super().call_soon_threadsafe(*args, **kwargs)
        if self.armed and threading.current_thread() is not threading.main_thread():
            hold()
        return handle


class Face:
    name = "face"
    restricted = False

    def capabilities_json(self):
        return "{}"

    async def deliver_json(self, view, delivery):
        return "ack"

    async def event_json(self, view, event):
        return None

    def _bind_deliverable(self, check):
        pass

    def _bind_events(self, events):
        pass

    def _bind_a2a_store(self, store):
        pass

    def _bind_capabilities_changed(self, changed):
        pass

    async def _outbound(self, send):
        pass

    async def _close(self):
        pass


class Said:  # tells when a refusal is written to it, and passes it on
    def __init__(self, to):
        self.to = to

    def write(self, text):
        self.to.write(text)
        if "refused" in text:
            kept.set()

    def flush(self):
        self.to.flush()


logged = threading.Event()
kept = threading.Event()


def sink(level, event, logger, fields):
    if event != "held":
        return
    logged.set()
    if case == "stuck":
        threading.Event().wait()
    hold()


def freed(_):
    logged.set()
    hold()


def log():
    ac._native._log_for_testing("info", "held", "", "")
    logged.wait()


if case == "forked first":
    # A server that loads the host once and forks its workers.
    worker = os.fork()
    if worker:
        os._exit(os.waitstatus_to_exitcode(os.waitpid(worker, 0)[1]))

# Ends a child that hangs before the test's own limit does, with its stacks
# on stderr: the test's failure would only show who waits for it.
faulthandler.dump_traceback_later(8, exit=True)

tables = {"relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
          "daemon": {"data_dir": data, "keystore": "file"}}
node = ac.Node.open(json.dumps(tables), config_path=data + "-config.toml",
                    root_owned=False, environ={})


async def main():
    loop = asyncio.get_running_loop()
    # The sink keeps this script's globals alive, and the node with them: it
    # isn't dropped at the exit, only stopped.
    # The log writer releases what the binding dropped, as an adapter's
    # thread does: `release` has neither, so only the awaitable's end does.
    assert case == "release" or ac.forward_node_logs(sink)
    # A stop waits for an adapter's thread, which the case would hold.
    without = ("stopped", "release", "late stop", "late take", "refused")
    adapters = [] if case in without else [Face()]
    await node.start_with_adapters(adapters, deliveries=True)
    if case in ("log", "stuck"):
        return log()
    if case == "raises":
        raise ValueError("the host failed")
    if case == "forked":
        return
    if case in ("exits", "forked first"):
        sys.exit(3)
    if case == "cancelled":
        # The loop's end cancels the wait for it, not the stop.
        stopping = asyncio.ensure_future(node.stop(flush=0))
        return
    if case == "unclosed":
        # Its loop has the adapter's close, and ends before it gets to it.
        loop.kept = []
        stopping = asyncio.ensure_future(node.stop(flush=0))
        kept.wait()
        return
    if case == "closed":
        # The adapter's close comes to a loop that is closed by then.
        loop.closed = threading.Event()
        stopping = asyncio.ensure_future(node.stop(flush=0))
        kept.wait()
        return
    if case in ("late stop", "late take"):
        # The result comes to a loop that is closed by then.
        loop.closed = threading.Event()
        late = node.stop(flush=0) if case == "late stop" else node.delivery_queue().take()
        kept.wait()
        return
    if case == "refused":
        # The loop is open and doesn't take the result.
        loop.refuses, sys.stderr = True, Said(sys.stderr)
        late = node.stop(flush=0)
        kept.wait()
        return
    if case == "release":
        # The binding frees the awaitable last, on a thread of its own.
        late = data + "-late"
        os.mkfifo(late)
        ac._native._end_late_for_testing(late)
        take = node.delivery_queue().take()
        gone = weakref.ref(take, freed)
        await take
        del take
        # The loop holds it until this yields. It lets go first: were this
        # thread the last to, it would wait in `freed` for its own exit.
        await asyncio.sleep(0)
        with open(late, "wb") as fifo:
            fifo.write(b"now")
        logged.wait()
        return
    loop.armed = True
    if case == "stopped":
        await node.stop(flush=0)
    elif case == "open":
        await node.delivery_queue().take()
    else:
        view, delivery = sys.stdin.read().splitlines()
        # The dispatcher's thread hands it over, another reports the answer.
        await node._hand_over_for_testing("face", view, delivery)


if case == "stuck":
    ac._native._exit_limit_for_testing(0)
with asyncio.Runner(loop_factory=Loop) as runner:
    runner.run(main())
os.write(1, b"main done\\n")
if case == "forked":
    warnings.simplefilter("ignore")  # Python's own, about the threads
    child = os.fork()
    if not child:
        # Only the handlers: what Python ends after them is a copy of threads
        # and locks the child doesn't have.
        since = time.monotonic()
        atexit._run_exitfuncs()
        os._exit(7 if time.monotonic() - since < 5 else 8)
    sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))
if case == "stuck":
    sys.exit(3)
"""

VIEW = {
    "group_id": "g",
    "name": "g",
    "purpose": "p",
    "epoch": 1,
    "floor": "open",
    "floor_holder": None,
}
DELIVERY = {
    "group_id": "g",
    "msg_id": "m1",
    "kind": "a2a.message",
    "body": {"parts": [{"text": "hi"}]},
    "sender": {"identity": "ac:v0:peer", "instance_id": "p1", "verified": False},
    "to": ["*"],
    "addressed_to_me": True,
    "scope": "g",
    "trust_state": {},
    "origin": "agent",
    "hop": 0,
    "inner": {},
}


def _run(tmp_path: Path, case: str) -> subprocess.CompletedProcess[str]:
    """The child's end, once its node is seen to have been stopped."""
    data = tmp_path / "data"
    done = subprocess.run(
        [sys.executable, "-X", "faulthandler", "-c", _CHILD, str(data), case],
        input=f"{json.dumps(VIEW)}\n{json.dumps(DELIVERY)}\n",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, "RUST_BACKTRACE": "1"},
    )
    # A store that was closed leaves no write-ahead log.
    left = list(data.glob("*-wal"))
    assert not left, f"exit status {done.returncode}, stderr:\n{done.stderr}"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    again = ac.Node.open(
        json.dumps(tables),
        config_path=tmp_path / "data-config.toml",
        root_owned=False,
        environ={},
    )
    assert again.is_open
    return done


@pytest.mark.parametrize("case", ["stopped", "open", "dispatcher", "log", "release"])
def test_the_exit_waits_for_a_thread_that_is_inside_python(tmp_path: Path, case: str) -> None:
    done = _run(tmp_path, case)
    assert done.returncode == 0, done.stderr
    held = 2 if case == "dispatcher" else 1
    said = ["main done"] + ["thread done"] * held + ["host's handler"]
    assert sorted(done.stdout.splitlines()) == sorted(said)


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ("raises", 1),
        ("exits", 3),
        ("cancelled", 0),
        ("unclosed", 0),
        ("closed", 0),
        ("late stop", 0),
        ("late take", 0),
        ("forked first", 3),
    ],
)
def test_a_host_that_ends_without_stopping_its_node_leaves_it_stopped(
    tmp_path: Path, case: str, status: int
) -> None:
    done = _run(tmp_path, case)
    assert done.returncode == status, done.stderr
    assert done.stdout.splitlines()[-1] == "host's handler"
    # Its own end, and nothing else, on stderr.
    assert ("ValueError: the host failed" in done.stderr) == (case == "raises")
    assert case == "raises" or done.stderr == ""


def test_a_result_an_open_loop_refuses_is_told(tmp_path: Path) -> None:
    """Only a closed loop, which nobody waits on any more, is passed over in
    silence."""
    done = _run(tmp_path, "refused")
    assert done.returncode == 0, done.stderr
    assert done.stderr.splitlines()[-1] == "RuntimeError: refused"


def test_a_process_forked_from_a_host_with_an_open_node_exits_at_once(tmp_path: Path) -> None:
    """It has the node and none of the threads that could stop it. The host
    itself stops the node at its own exit."""
    done = _run(tmp_path, "forked")
    assert done.returncode == 7, done.stderr
    assert done.stderr == ""


def test_a_stuck_thread_doesnt_hold_the_exit_up(tmp_path: Path) -> None:
    """The exit goes on without it once the limit is over: the nodes are
    stopped, and the host's exit handler, output and status are its own."""
    done = _run(tmp_path, "stuck")
    assert done.stdout.splitlines() == ["main done", "host's handler"]
    assert done.returncode == 3, done.stderr
    said = "agentconnect: Python exits while a thread is still busy in it: the log writer"
    assert done.stderr.splitlines() == [said]
