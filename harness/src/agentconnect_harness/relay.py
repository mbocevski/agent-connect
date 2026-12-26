"""The real relay binary, run on a random loopback port with a temp database.

``just build-relay-dev`` builds the binary (:mod:`agentconnect_harness.binaries`).
``AC_RELAY_BIN`` points at a prebuilt one.
The relay uses the system clock: the harness controls daemon time only, so
relay TTL behaviour stays covered by the relay's own Rust tests.
"""

from __future__ import annotations

import errno
import os
import socket
import subprocess
import threading
from collections.abc import Awaitable, Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from agentconnect_harness import binaries

REPO = Path(__file__).resolve().parents[3]
READY_LINE = "relay listening"
# How long a relay may take to exit once told to, in seconds.
EXIT_WITHIN = 10.0


def relay_binary() -> Path:
    """The relay binary; an error if it is missing or older than its sources
    (:mod:`agentconnect_harness.binaries`)."""
    override = os.environ.get("AC_RELAY_BIN", "")
    if override:
        return Path(override)
    return binaries.binary("agentconnect-relay")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def on_free_port[T](start: Callable[[int], Awaitable[T]], attempts: int = 5) -> T:
    """`start(port)` on a free loopback port. The port is probed and released
    first, so another process (another xdist worker) can bind it before
    `start` does: on EADDRINUSE, try another port, as `run_relay` does."""
    for _ in range(attempts - 1):
        try:
            return await start(free_port())
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
    return await start(free_port())


@dataclass
class RelayProcess:
    port: int
    proc: subprocess.Popen[str]
    # Its database file (the WAL and journal sit next to it), and every line
    # it has logged: what a test can read of what the relay keeps and says.
    db: Path
    output: list[str] = field(default_factory=list)

    @property
    def host(self) -> str:
        """The host string clients sign (``AC_RELAY_HOST``)."""
        return f"127.0.0.1:{self.port}"

    @property
    def ws_url(self) -> str:
        return f"ws://{self.host}"

    @property
    def http_url(self) -> str:
        return f"http://{self.host}"


def _stop(proc: subprocess.Popen[str], output: list[str], drain: threading.Thread) -> None:
    """Stop the relay. One that doesn't exit in time is killed, and the error
    carries the end of its log: nothing else is left to find the reason in."""
    proc.terminate()
    try:
        proc.wait(timeout=EXIT_WITHIN)
    except subprocess.TimeoutExpired as slow:
        proc.kill()
        proc.wait()
        drain.join()
        slow.add_note("The end of the relay's log:\n" + "".join(output[-50:]))
        raise


@contextmanager
def run_relay(tmp: Path, extra: Mapping[str, str] | None = None) -> Generator[RelayProcess]:
    """Start the relay and wait for its "listening" log line (no polling).
    ``extra`` adds to, or overrides, the relay's environment (its limits)."""
    binary = relay_binary()
    for _ in range(5):
        port = free_port()
        env = {
            **os.environ,
            "AC_RELAY_ADDR": f"127.0.0.1:{port}",
            "AC_RELAY_HOST": f"127.0.0.1:{port}",
            "AC_RELAY_DB": str(tmp / f"relay-{port}.db"),
            # Every node reaches the relay from loopback, so the per-address
            # limits would be shared by the whole session (SPEC 8.1.1, 8.3).
            "AC_RELAY_REST_PER_ADDRESS_PER_MIN": "100000",
            "AC_RELAY_REST_JUNK_PER_ADDRESS_PER_MIN": "100000",
            "AC_RELAY_INVITES_PER_ADDRESS": "100000",
            "AC_RELAY_GROUPS_PER_ADDRESS": "100000",
            # Its own free port, so parallel relays don't collide on the
            # default operator listener.
            "AC_RELAY_METRICS_ADDR": "127.0.0.1:0",
            # Every node connects from loopback: one source for the relay.
            "AC_RELAY_MAX_CONNECTIONS_PER_SOURCE": "4096",
            "AC_RELAY_MAX_HTTP_CONNECTIONS_PER_SOURCE": "4096",
            "AC_RELAY_MAX_UNAUTHENTICATED": "4096",
            "RUST_LOG": "info",
            "NO_COLOR": "1",
            **(extra or {}),
        }
        proc = subprocess.Popen(  # noqa: S603
            [str(binary)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if proc.stdout is None:
            msg = "no relay output pipe"
            raise RuntimeError(msg)
        ready = False
        output: list[str] = []
        for line in proc.stdout:
            output.append(line)
            if READY_LINE in line:
                ready = True
                break
        if ready:
            # Keep draining output so the relay never blocks on a full pipe,
            # and keep it for the tests that read what the relay logs.
            drain = threading.Thread(target=output.extend, args=(proc.stdout,), daemon=True)
            drain.start()
            try:
                yield RelayProcess(port, proc, tmp / f"relay-{port}.db", output)
            finally:
                _stop(proc, output, drain)
            return
        proc.wait(timeout=10)  # port taken between probe and bind: retry
    msg = "relay did not start"
    raise RuntimeError(msg)
