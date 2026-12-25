"""A node's stop ends every ``Node.call`` under way, however long the relay
would keep it waiting."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac

#: Far below the 30 s a request waits for the relay's answer.
PROMPT_SECS = 10

#: The 25 rounds of a race, in tests of their own: a round opens a node, which
#: takes up to 0.4 s on a busy macOS runner, and all in one took 10 s there.
PARTS, ROUNDS = 5, 5


class SilentRelay:
    """A relay on loopback that takes every connection, reads what it is
    sent and never answers."""

    def __init__(self) -> None:
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        self._conns: list[socket.socket] = []
        self._heard = b""
        self._changed = threading.Condition()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            self._conns.append(conn)
            threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _read(self, conn: socket.socket) -> None:
        try:
            while data := conn.recv(65536):
                with self._changed:
                    self._heard += data
                    self._changed.notify_all()
        except OSError:
            return

    def wait_request(self, method: str, times: int = 1) -> None:
        """Until ``times`` requests of ``method`` for an invite have come."""
        start = f"{method} /v0/invites".encode()
        with self._changed:
            assert self._changed.wait_for(lambda: self._heard.count(start) >= times, PROMPT_SECS), (
                f"the relay heard no {method} for an invite"
            )

    def close(self) -> None:
        self._listener.close()
        for conn in self._conns:
            conn.close()


@pytest.fixture
def relay() -> Iterator[SilentRelay]:
    silent = SilentRelay()
    yield silent
    silent.close()


@pytest.fixture
def callers() -> Iterator[ThreadPoolExecutor]:
    with ThreadPoolExecutor(8) as pool:
        yield pool


class Host:
    """A started node over ``relay``, called as its human."""

    def __init__(self, data: Path, relay: SilentRelay, *, test_clock: bool = False) -> None:
        tables = {
            "relay": {"url": f"ws://127.0.0.1:{relay.port}", "host": "relay.test"},
            "daemon": {"data_dir": str(data), "keystore": "file"},
        }
        opening: dict[str, Any] = {
            "config_path": data.parent / "config.toml",
            "root_owned": False,
            "environ": {},
        }
        if test_clock:
            opening |= {"seed": 1, "now_secs": 1_800_000_000.0}
            self.node = ac.Node._open_for_testing(json.dumps(tables), **opening)
        else:
            self.node = ac.Node.open(json.dumps(tables), **opening)
        self.node.start()
        self._token = (data / "human-token").read_text().strip()

    def call(self, method: str, target: str, body: dict[str, Any] | None = None) -> Any:
        """The answer of a call that has to succeed."""
        status, data = self.node.call(
            method,
            target,
            token=self._token,
            restricted_socket=False,
            body=None if body is None else json.dumps(body).encode(),
        )
        assert status == 200, data
        return json.loads(data)


@pytest.fixture(params=range(PARTS))
def part() -> None:
    """Runs a race's test once for each part of its rounds."""


@pytest.fixture
async def host(tmp_path: Path, relay: SilentRelay) -> AsyncIterator[Host]:
    started = Host(tmp_path / "data", relay)
    yield started
    await started.node.stop()


def _interrupted(call: Future[Any]) -> None:
    """The stop ended ``call`` part way, and it says what that may mean."""
    with pytest.raises(ac.CallInterruptedError, match="may have taken effect"):
        call.result(timeout=PROMPT_SECS)


async def test_a_stop_ends_the_calls_waiting_for_the_relay(
    host: Host, relay: SilentRelay, callers: ThreadPoolExecutor
) -> None:
    """Each returns before the stop has finished, and says it may have
    taken effect: the relay has its request."""
    gid = host.call("POST", "/v0/groups", {"name": "g", "purpose": "p"})["group_id"]
    calls = [callers.submit(host.call, "POST", f"/v0/groups/{gid}/invites", {}) for _ in range(3)]
    await asyncio.to_thread(relay.wait_request, "POST", len(calls))
    assert not any(call.done() for call in calls)
    await asyncio.wait_for(host.node.stop(), PROMPT_SECS)
    for call in calls:
        _interrupted(call)


async def test_an_ended_call_leaves_a_store_that_opens_again_at_once(
    host: Host, relay: SilentRelay, callers: ThreadPoolExecutor, tmp_path: Path
) -> None:
    """The invite whose registration was cut short stays recorded as
    registering, with its secret, which is what the next connect revokes it
    by; nothing half-done is left open. The next run has the group and
    makes invites in it as before."""
    data = tmp_path / "data"
    gid = host.call("POST", "/v0/groups", {"name": "g", "purpose": "p"})["group_id"]
    call = callers.submit(host.call, "POST", f"/v0/groups/{gid}/invites", {})
    await asyncio.to_thread(relay.wait_request, "POST")
    await asyncio.wait_for(host.node.stop(), PROMPT_SECS)
    # No wait for the call, nor any retry: the stop let go of the directory.
    db = ac.Database(str(data / "daemon.sqlite3"), (data / "keys" / "db_key").read_bytes())
    ((invite_id, *kept),) = db.query("SELECT invite_id, group_id, status FROM invites", [])
    assert kept == [gid, "registering"]
    assert db.query("PRAGMA integrity_check", []) == [("ok",)]
    db.close()
    assert (data / "keys" / f"invite__{invite_id}").exists()
    again = Host(data, relay)
    try:
        _interrupted(call)
        assert again.call("GET", f"/v0/groups/{gid}")["group_id"] == gid
        second = callers.submit(again.call, "POST", f"/v0/groups/{gid}/invites", {})
        await asyncio.to_thread(relay.wait_request, "POST", 2)
    finally:
        await asyncio.wait_for(again.node.stop(), PROMPT_SECS)
    _interrupted(second)


async def test_a_call_after_the_stop_is_refused(host: Host) -> None:
    """From the moment `stop` is called, before it has finished: nothing
    ran, so the refusal isn't the one that says it might have."""
    stopping = asyncio.ensure_future(host.node.stop())
    for _ in range(2):
        with pytest.raises(RuntimeError, match=r"^the node is stopped$") as refused:
            host.call("GET", "/v0/status")
        assert not isinstance(refused.value, ac.CallInterruptedError)
        await asyncio.wait_for(asyncio.shield(stopping), PROMPT_SECS)


@pytest.mark.usefixtures("part")
async def test_a_call_racing_a_stop_ends_with_it(
    tmp_path: Path, relay: SilentRelay, callers: ThreadPoolExecutor
) -> None:
    """Wherever the stop catches a call, before it begins, at work or
    waiting for the relay, the call returns, the stop ends, and the data
    directory opens again."""
    data = tmp_path / "data"
    for _ in range(ROUNDS):
        host = Host(data, relay)
        together = threading.Barrier(5)

        def call(host: Host = host, together: threading.Barrier = together) -> Any:
            together.wait(PROMPT_SECS)
            gid = host.call("POST", "/v0/groups", {"name": "g", "purpose": "p"})["group_id"]
            return host.call("POST", f"/v0/groups/{gid}/invites", {})

        calls = [callers.submit(call) for _ in range(4)]
        await asyncio.to_thread(together.wait, PROMPT_SECS)
        await asyncio.wait_for(host.node.stop(), PROMPT_SECS)
        for done in calls:
            with pytest.raises(RuntimeError, match=r"^the node (is )?stopped"):
                done.result(timeout=PROMPT_SECS)


@pytest.mark.usefixtures("part")
async def test_calls_racing_two_stops_end_before_either_does(
    tmp_path: Path, relay: SilentRelay, callers: ThreadPoolExecutor
) -> None:
    """Two threads stop the node while others call it. Whichever stop comes
    second waits for the first, so once either has ended the data directory
    opens again."""
    data = tmp_path / "data"
    for _ in range(ROUNDS):
        host = Host(data, relay)
        together = threading.Barrier(5)

        def call(host: Host = host, together: threading.Barrier = together) -> Any:
            together.wait(PROMPT_SECS)
            gid = host.call("POST", "/v0/groups", {"name": "g", "purpose": "p"})["group_id"]
            return host.call("POST", f"/v0/groups/{gid}/invites", {})

        def stop(host: Host = host, together: threading.Barrier = together) -> None:
            async def stopped() -> None:
                await host.node.stop()

            together.wait(PROMPT_SECS)
            asyncio.run(stopped())
            ac.Database(
                str(data / "daemon.sqlite3"), (data / "keys" / "db_key").read_bytes()
            ).close()
            assert not host.node.is_open

        calls = [callers.submit(call) for _ in range(3)]
        for stopping in [callers.submit(stop) for _ in range(2)]:
            await asyncio.wait_for(asyncio.wrap_future(stopping), PROMPT_SECS)
        for done in calls:
            with pytest.raises(RuntimeError, match=r"^the node (is )?stopped"):
                done.result(timeout=PROMPT_SECS)


async def test_a_stop_cancelled_at_once_still_ends_the_calls(
    tmp_path: Path, relay: SilentRelay, callers: ThreadPoolExecutor
) -> None:
    """Cancelling a stop skips its flush, never its wait for the calls: the
    next stop ends with the calls ended and the directory free."""
    data = tmp_path / "data"
    for i in range(10):
        host = Host(data, relay)
        gid = host.call("POST", "/v0/groups", {"name": "g", "purpose": "p"})["group_id"]
        call = callers.submit(host.call, "POST", f"/v0/groups/{gid}/invites", {})
        await asyncio.to_thread(relay.wait_request, "POST", i + 1)
        first = asyncio.ensure_future(host.node.stop())
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        await asyncio.wait_for(host.node.stop(), PROMPT_SECS)
        _interrupted(call)


async def _overdue(host: Host, stopping: asyncio.Future[None]) -> None:
    """Move the test's clock on, a second at a time, until the stop is given
    up on: not before ten of them. The watch runs on another thread, so how
    many more pass until it is seen depends on the machine."""
    passed = 0
    async with asyncio.timeout(PROMPT_SECS):
        while not stopping.done():
            host.node._advance_for_testing(1)
            passed += 1
            await asyncio.sleep(0)
    assert passed >= 10


async def _ended(host: Host) -> None:
    """An overdue stop has ended by itself."""
    async with asyncio.timeout(PROMPT_SECS):
        while True:
            try:
                await host.node.stop()
                return
            except ac.StopOverdueError:
                await asyncio.sleep(0)


async def test_a_stop_that_blocks_its_own_thread_says_so(
    tmp_path: Path, relay: SilentRelay
) -> None:
    """As one does inside the store while the disk doesn't answer: the watch
    was told of the step just before, and must run all the same."""
    native = ac._native
    data = tmp_path / "data"
    host = Host(data, relay, test_clock=True)
    native._arm_drop_gate_for_testing()
    try:
        stopping = asyncio.ensure_future(host.node.stop())
        await asyncio.to_thread(_until_it_waits)
        await _overdue(host, stopping)
        with pytest.raises(ac.StopOverdueError, match=r"for a test's gate; .* locked"):
            await stopping
        with pytest.raises(ac.DataDirLockedError):
            Host(data, relay)
    finally:
        native._open_drop_gate_for_testing()
    await _ended(host)
    again = Host(data, relay)
    await again.node.stop()


async def test_a_stop_that_takes_far_too_long_says_so_and_keeps_the_directory_locked(
    tmp_path: Path, relay: SilentRelay, callers: ThreadPoolExecutor
) -> None:
    """A call holds the node and doesn't end. The stop gives its callers an
    error that names it, goes on, and lets go of the directory once it ends."""
    native = ac._native
    data = tmp_path / "data"
    host = Host(data, relay, test_clock=True)
    native._arm_drop_gate_for_testing()
    call = callers.submit(host.call, "GET", "/v0/groups")
    await asyncio.to_thread(_until_it_waits)
    try:
        stopping = asyncio.ensure_future(host.node.stop())
        await _overdue(host, stopping)
        with pytest.raises(ac.StopOverdueError, match=r"for the host's calls; .* locked"):
            await stopping
        with pytest.raises(ac.StopOverdueError, match="the host's calls"):  # another caller's
            await host.node.stop()
        with pytest.raises(ac.DataDirLockedError):
            Host(data, relay)
    finally:
        native._open_drop_gate_for_testing()
    assert call.result(timeout=PROMPT_SECS) is not None
    await _ended(host)
    again = Host(data, relay)
    await again.node.stop()


def _until_it_waits() -> None:
    """Until something waits at the armed gate."""
    while ac._native._drop_gate_for_testing() == "armed":
        pass


async def test_a_call_that_has_the_node_as_it_stops_keeps_nothing_of_it(
    tmp_path: Path, relay: SilentRelay, callers: ThreadPoolExecutor
) -> None:
    """A call has taken the node, and goes on only once a stop has taken it
    too. The stop waits for it, and once both have ended the data directory
    opens again, though the stopped ``Node`` still exists."""
    native = ac._native
    data = tmp_path / "data"
    host = Host(data, relay)
    native._arm_drop_gate_for_testing()
    call = callers.submit(host.call, "GET", "/v0/groups")
    await asyncio.to_thread(_until_it_waits)
    stopping = asyncio.ensure_future(host.node.stop())
    assert not host.node.is_open
    native._open_drop_gate_for_testing()
    await asyncio.wait_for(stopping, PROMPT_SECS)
    assert native._drop_gate_for_testing() == "opened"
    # It had nothing to wait for, so it answered.
    assert call.result(timeout=PROMPT_SECS) is not None
    again = Host(data, relay)
    await again.node.stop()
