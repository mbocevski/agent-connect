"""The Rust node's local API on its socket (`Node.serve`), as the Python
daemon serves it: the runtime's own server and route table, the socket bound
0600 and never over another file, each request admitted by its token, the
socket gone once the node stops. With the test hooks, a node opens with
seeded keys and a clock the test drives.

Each node opens a fresh data directory with volatile keys. Nothing listens
on the relay's address, so its link only retries, except where a test takes
the harness's relay."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

import agentconnect_core as ac
from agentconnect.api_tls import (
    CERT_FILE,
    FINGERPRINT_FILE,
    KEY_FILE,
    LIFETIME,
    ensure_certificate,
)
from agentconnect.sockets import bind_path, local_async_tcp_transport, tcp_base_url
from agentconnect_harness.relay import RelayProcess

START = 1_800_000_000


def _tables(data: Path, relay: tuple[str, str] = ("ws://127.0.0.1:9", "relay.test")) -> str:
    return json.dumps(
        {
            "relay": {"url": relay[0], "host": relay[1]},
            "daemon": {"data_dir": str(data), "keystore": "file"},
        }
    )


def _open(
    data: Path,
    seed: int = 7,
    now: float = START,
    relay: tuple[str, str] = ("ws://127.0.0.1:9", "relay.test"),
) -> ac.Node:
    return ac.Node._open_for_testing(
        _tables(data, relay),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
        seed=seed,
        now_secs=now,
    )


async def _request(
    sock: Path, method: str, path: str, token: str | None, body: Any = None
) -> tuple[int, dict[str, Any]]:
    """One request over the socket, as a client sends it: the answer's
    status and JSON."""
    reader, writer = await asyncio.open_unix_connection(str(bind_path(sock)))
    payload = b"" if body is None else json.dumps(body).encode()
    head = [f"{method} {path} HTTP/1.1", "Host: localhost", f"Content-Length: {len(payload)}"]
    if token is not None:
        head.append(f"Authorization: Bearer {token}")
    if body is not None:
        head.append("Content-Type: application/json")
    writer.write(("\r\n".join(head) + "\r\n\r\n").encode() + payload)
    await writer.drain()
    raw = await reader.read()
    writer.close()
    status_line, _, rest = raw.partition(b"\r\n")
    _, _, answer = rest.partition(b"\r\n\r\n")
    return int(status_line.split()[1]), json.loads(answer)


@pytest.fixture
def short(tmp_path: Path) -> Iterator[Path]:
    """A short directory for the data: the socket goes in it, and a long
    path is bound elsewhere (`bind_path`)."""
    d = Path(tempfile.mkdtemp(prefix="ac-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
async def served(short: Path) -> AsyncIterator[tuple[ac.Node, Path, Path]]:
    data = short / "data"
    node = _open(data)
    node.start()
    node.serve()
    try:
        yield node, data, data / "agentconnectd.sock"
    finally:
        await node.stop()


async def test_the_node_serves_its_api_on_a_private_socket(
    served: tuple[ac.Node, Path, Path],
) -> None:
    """The socket is where the Python daemon puts it, mode 0600; a request
    with the human's token is answered by the node's own route table; one
    with no token, or another token, is refused before any route runs."""
    _, data, sock = served
    bound = bind_path(sock)
    assert stat.S_ISSOCK(bound.stat().st_mode)
    assert stat.S_IMODE(bound.stat().st_mode) == 0o600
    human = (data / "human-token").read_text().strip()
    code, status = await _request(sock, "GET", "/v0/status", human)
    assert code == 200, status
    assert status["identity"].startswith("ac:v0:")
    for token in (None, "not-a-token"):
        code, refused = await _request(sock, "GET", "/v0/status", token)
        assert code == 401, refused
        assert refused["code"] == "auth_failed"


async def test_a_timestamped_route_follows_the_test_clock(short: Path, relay: RelayProcess) -> None:
    """A test node's clock starts where the test says and moves only when it
    is advanced: the last time it was online, while its link is up, and an
    invite's expiry follow it. On the harness's relay, with its clock
    started at the real time (the relay checks a signature's time)."""
    start = int(time.time())
    data = short / "data"
    node = _open(data, now=start, relay=(relay.ws_url, relay.host))
    node.start()
    node.serve()
    sock = data / "agentconnectd.sock"
    human = (data / "human-token").read_text().strip()
    try:

        async def status() -> dict[str, Any]:
            code, answer = await _request(sock, "GET", "/v0/status", human)
            assert code == 200, answer
            return answer

        async def connected() -> None:
            # The node has no pulse to wait on: polled, as TESTING.md says.
            while not (await status())["relay"]["connected"]:  # noqa: ASYNC110
                await asyncio.sleep(0.001)

        await asyncio.wait_for(connected(), 10)
        assert (await status())["offline"]["last_online_at"] == start
        code, group = await _request(sock, "POST", "/v0/groups", human, {"name": "g"})
        assert code == 200, group
        path = f"/v0/groups/{group['group_id']}/invites"
        code, invite = await _request(sock, "POST", path, human, {"ttl_secs": 60})
        assert code == 200, invite
        assert invite["expires_at"] == start + 60
        node._advance_for_testing(100)
        assert (await status())["offline"]["last_online_at"] == start + 100
        code, invite = await _request(sock, "POST", path, human, {"ttl_secs": 60})
        assert code == 200, invite
        assert invite["expires_at"] == start + 160
        with pytest.raises(ValueError, match="duration"):
            node._advance_for_testing(-1)
    finally:
        await node.stop()


async def test_a_test_nodes_timers_wait_for_its_clock(tmp_path: Path) -> None:
    """A test node sleeps on its test clock: a take that waits 5 s on the
    node's delivery queue answers only once the test has advanced the clock
    5 s, and at once then."""
    node = _open(tmp_path / "data")
    node.start(deliveries=True)
    try:
        queue = node.delivery_queue()
        taking = asyncio.ensure_future(queue.take(wait_secs=5.0))

        async def waiting() -> None:
            # The queue has no pulse to wait on: polled, as TESTING.md says.
            while queue.waiting == 0:  # noqa: ASYNC110
                await asyncio.sleep(0.001)

        await asyncio.wait_for(waiting(), 5)
        node._advance_for_testing(4.5)
        assert queue.waiting == 1
        assert not taking.done()
        node._advance_for_testing(0.5)
        assert (await asyncio.wait_for(taking, 5)).claim() == ("", [], False)
    finally:
        await node.stop()


async def test_a_test_nodes_next_wake_is_its_earliest_sleeper(tmp_path: Path) -> None:
    """How far a test node's clock is from its earliest sleeper: none before
    it starts, then the next try to reach the relay. The end of a take's wait
    isn't counted, though an advance ends it."""
    node = _open(tmp_path / "data")
    try:
        assert node._next_wake_for_testing() is None
        node.start(deliveries=True)
        queue = node.delivery_queue()
        taking = asyncio.ensure_future(queue.take(wait_secs=0.001))

        async def waiting() -> None:
            # Neither has a pulse to wait on: polled, as TESTING.md says.
            while queue.waiting == 0 or node._next_wake_for_testing() is None:  # noqa: ASYNC110
                await asyncio.sleep(0.001)

        await asyncio.wait_for(waiting(), 5)
        wake = node._next_wake_for_testing()
        assert wake is not None
        assert 0.001 < wake <= 5.0
        assert not taking.done()
        node._advance_for_testing(wake)
        after = node._next_wake_for_testing()
        assert after is None or after > 0
        await asyncio.wait_for(taking, 5)
    finally:
        await node.stop()


async def test_a_seed_makes_the_same_identity(tmp_path: Path) -> None:
    """The same seed, the same identity; another seed, another. A node on
    the system clock can't be advanced."""
    nodes = [_open(tmp_path / n, seed) for n, seed in (("a", 7), ("b", 7), ("c", 8))]
    try:
        assert nodes[0].me == nodes[1].me != nodes[2].me
    finally:
        for node in nodes:
            await node.stop()
    plain = ac.Node.open(
        _tables(tmp_path / "d"),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
    )
    try:
        with pytest.raises(RuntimeError, match="system clock"):
            plain._advance_for_testing(1)
    finally:
        await plain.stop()


async def test_serving_is_refused_out_of_turn_and_stopping_removes_the_socket(
    short: Path,
) -> None:
    """Serving before the start, or twice, is refused; stopping the node
    stops the server and removes its socket."""
    data = short / "data"
    node = _open(data)
    with pytest.raises(RuntimeError, match="once it started"):
        node.serve()
    node.start()
    node.serve()
    with pytest.raises(RuntimeError, match="serves already"):
        node.serve()
    sock = bind_path(data / "agentconnectd.sock")
    assert sock.exists()
    await node.stop()
    assert not sock.exists()
    with pytest.raises(RuntimeError, match="stopped"):
        node.serve()


async def test_a_file_where_the_socket_goes_is_never_replaced(short: Path) -> None:
    """A file that isn't a socket where the socket goes is refused, as the
    Python daemon refuses it, and left as it was."""
    data = short / "data"
    node = _open(data)
    node.start()
    sock = bind_path(data / "agentconnectd.sock")
    sock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    sock.write_text("not a socket")
    try:
        with pytest.raises(FileExistsError, match="not a socket"):
            node.serve()
        assert sock.read_text() == "not a socket"
    finally:
        await node.stop()


async def test_a_socket_that_cant_be_bound_says_why_as_the_system_does(short: Path) -> None:
    """The system's own error number, so Python picks its subclass, and the
    path it was for."""
    closed = short / "closed"
    closed.mkdir()
    sock = closed / "api.sock"
    node = _open_with(short / "data", {"api": {"socket": str(sock)}})
    node.start()
    closed.chmod(0o500)
    try:
        if os.geteuid() == 0:
            pytest.skip("root writes anywhere")
        with pytest.raises(PermissionError) as raised:
            node.serve()
        assert raised.value.errno == errno.EACCES
        assert str(sock) in str(raised.value)
    finally:
        closed.chmod(0o700)
        await node.stop()


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
async def test_the_separate_os_user_mode_serves_through_its_gate(short: Path) -> None:
    """In the separate-OS-user mode the socket is served through the gate
    the open checked, never an open one: in the agents' directory and open to
    its group, with the agent's token beside it and not the human's."""
    data, agent = short / "data", short / "agent"
    tables = json.loads(_tables(data))
    tables["isolation"] = {
        "enabled": True,
        "agent_dir": str(agent),
        "group": str(os.getgid()),
        "agent_users": [str(os.geteuid() + 1)],
    }
    node = ac.Node._open_for_testing(
        json.dumps(tables),
        config_path=short / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
        seed=7,
        now_secs=START,
    )
    try:
        node.start()
        node.serve()
        sock = agent / "agentconnectd.sock"
        assert node.address == str(sock)
        assert stat.S_IMODE(sock.stat().st_mode) == 0o660
        assert (agent / "api-token").read_bytes() == (data / "api-token").read_bytes()
        assert not (agent / "human-token").exists()
        human = (data / "human-token").read_text().strip()
        code, status = await _request(sock, "GET", "/v0/status", human)
        assert code == 200, status
    finally:
        await node.stop()


async def test_a_node_started_without_the_queue_shows_a_group(
    served: tuple[ac.Node, Path, Path],
) -> None:
    """A node started without the delivery queue still starts its adapters,
    with none, as the Python runtime does: a group's view answers, and
    delivers to nothing."""
    _, data, sock = served
    human = (data / "human-token").read_text().strip()
    code, group = await _request(sock, "POST", "/v0/groups", human, {"name": "g"})
    assert code == 200, group
    code, view = await _request(sock, "GET", f"/v0/groups/{group['group_id']}", human)
    assert code == 200, view
    assert view["delivers_to"] == []


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _open_with(data: Path, tables: dict[str, Any]) -> ac.Node:
    """A test node with ``tables`` added to its configuration."""
    return ac.Node._open_for_testing(
        json.dumps(json.loads(_tables(data)) | tables),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
        seed=7,
        now_secs=START,
    )


async def test_a_port_in_use_says_so_as_the_system_does(short: Path) -> None:
    """The system's own error number, and the address it was for."""
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = int(taken.getsockname()[1])
        node = _open_with(short / "data", {"api": {"tcp_port": port}})
        node.start()
        try:
            with pytest.raises(OSError, match=f"127.0.0.1:{port}") as raised:
                node.serve()
            assert raised.value.errno == errno.EADDRINUSE
        finally:
            await node.stop()


def _entries(data: Path) -> set[Path]:
    return set(data.iterdir()) if data.exists() else set()


def _remove_all_but(data: Path, keep: set[Path]) -> None:
    """Undo what an open added to ``data``: its keys were held in memory and
    are gone with the node, so nothing opens that database again."""
    for path in _entries(data) - keep:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()


async def _open_tcp(data: Path, api_clock: float | None = None) -> tuple[ac.Node, int]:
    """A test node configured for loopback TCP, started and serving on a
    free port (tried again if another process took it meanwhile), its API
    server on a test clock from ``api_clock`` when given."""
    there = _entries(data)
    for _ in range(5):
        port = _free_port()
        node = _open_with(data, {"api": {"tcp_port": port}})
        node.start()
        if api_clock is not None:
            node._set_api_clock_for_testing(api_clock)
        try:
            node.serve()
        except OSError as e:
            await node.stop()
            if e.errno != errno.EADDRINUSE:
                raise
            _remove_all_but(data, there)
            continue  # the port was taken meanwhile: another
        return node, port
    raise AssertionError("no free port")


async def test_a_port_taken_meanwhile_is_tried_again(
    short: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = short / "data"
    data.mkdir(mode=0o700)
    made = ensure_certificate(data, datetime.now(UTC))
    with socket.create_server(("127.0.0.1", 0)) as taken:
        ports = iter([int(taken.getsockname()[1]), _free_port()])
        monkeypatch.setattr(sys.modules[__name__], "_free_port", lambda: next(ports))
        node, _port = await _open_tcp(data)
    # What was in the directory before the first try is still there.
    assert (data / FINGERPRINT_FILE).read_text().strip() == made.fingerprint
    await node.stop()


async def _tcp_get(port: int, data: Path, path: str, **headers: str) -> httpx.Response:
    """A GET as the CLI sends it on loopback TCP: TLS verified against the
    certificate pinned in ``data`` before a byte is written."""
    async with httpx.AsyncClient(
        transport=local_async_tcp_transport(port, data), base_url=tcp_base_url(port)
    ) as client:
        return await client.get(path, headers=headers)


async def test_the_node_serves_loopback_tcp_to_a_pinning_client(short: Path) -> None:
    """With ``api.tcp_port`` set the node serves ``127.0.0.1:<port>`` over
    TLS, with no socket; the Python client, which trusts only the pinned
    certificate, is answered, and a browser's request is refused."""
    data = short / "data"
    node, port = await _open_tcp(data)
    try:
        assert node.address == f"https://127.0.0.1:{port}"
        assert not bind_path(data / "agentconnectd.sock").exists()
        for name in (CERT_FILE, KEY_FILE, FINGERPRINT_FILE):
            assert stat.S_IMODE((data / name).stat().st_mode) == 0o600, name
        human = (data / "human-token").read_text().strip()
        answer = await _tcp_get(port, data, "/v0/status", Authorization=f"Bearer {human}")
        assert answer.status_code == 200, answer.text
        assert answer.json()["identity"].startswith("ac:v0:")
        refused = await _tcp_get(
            port, data, "/v0/status", Authorization=f"Bearer {human}", Origin="https://x.test"
        )
        assert refused.status_code == 403
        assert refused.json() == {
            "code": "forbidden",
            "message": "browser requests are not accepted",
        }
    finally:
        await node.stop()
    assert node.address is None


async def test_a_test_clock_for_the_api_server_is_set_before_it_serves(short: Path) -> None:
    """The API server's test clock is its own: the certificate is dated by
    it, not by the node's clock, and only its renewal waits on it. There is
    none unless a test sets one, and none can be set once the node serves."""
    node = _open(short / "unserved")
    with pytest.raises(RuntimeError, match="system clock"):
        node._advance_api_for_testing(1)
    with pytest.raises(RuntimeError, match="system clock"):
        node._api_sleepers_for_testing()
    with pytest.raises(ValueError, match="after the Unix epoch"):
        node._set_api_clock_for_testing(-1)
    await node.stop()

    data = short / "data"
    node, _port = await _open_tcp(data, api_clock=START + 86_400)
    try:
        with pytest.raises(RuntimeError, match="serves already"):
            node._set_api_clock_for_testing(START)
        with pytest.raises(ValueError, match="duration"):
            node._advance_api_for_testing(-1)
        dated = datetime.fromtimestamp(START + 86_400, UTC)
        assert ensure_certificate(data, dated).not_after == dated + LIFETIME
        async with asyncio.timeout(10):
            while node._api_sleepers_for_testing() != 1:  # noqa: ASYNC110 - no pulse
                await asyncio.sleep(0.005)
    finally:
        await node.stop()
    assert node._api_sleepers_for_testing() == 0


async def test_a_certificate_the_python_daemon_made_is_served_unchanged(short: Path) -> None:
    """The Python daemon's certificate, still valid, is the one the node
    serves: no rotation at the cut-over, and clients keep their pin."""
    data = short / "data"
    data.mkdir(mode=0o700)
    made = ensure_certificate(data, datetime.now(UTC))
    node, port = await _open_tcp(data)
    try:
        assert (data / FINGERPRINT_FILE).read_text().strip() == made.fingerprint
        human = (data / "human-token").read_text().strip()
        answer = await _tcp_get(port, data, "/v0/status", Authorization=f"Bearer {human}")
        assert answer.status_code == 200, answer.text
    finally:
        await node.stop()


async def test_a_call_and_a_socket_request_share_the_nodes_caps(short: Path) -> None:
    """``Node.call`` routes through the node's one router, the one its server
    serves: the long polls one token may have waiting count both. With four
    waiting, two through the socket and two through ``call``, a fifth is
    refused either way; once they answer, one is let in again."""
    data = short / "data"
    node = _open(data)
    node.start(deliveries=True)
    node.serve()
    sock = data / "agentconnectd.sock"
    agent = (data / "api-token").read_text().strip()
    queue = node.delivery_queue()
    poll = "/v0/deliveries?timeout=60"

    def call(target: str) -> tuple[int, dict[str, Any]]:
        status, answer = node.call("GET", target, token=agent, restricted_socket=False)
        return status, json.loads(answer)

    async def waiting(n: int) -> None:
        # The queue has no pulse to wait on: polled, as TESTING.md says.
        async def poll_queue() -> None:
            while queue.waiting != n:  # noqa: ASYNC110
                await asyncio.sleep(0.001)

        try:
            await asyncio.wait_for(poll_queue(), 5)
        except TimeoutError:
            raise AssertionError(f"{queue.waiting} takes wait, not {n}") from None

    try:
        held = [
            asyncio.ensure_future(_request(sock, "GET", poll, agent)),
            asyncio.ensure_future(_request(sock, "GET", poll, agent)),
            asyncio.ensure_future(asyncio.to_thread(call, poll)),
            asyncio.ensure_future(asyncio.to_thread(call, poll)),
        ]
        await waiting(4)
        status, refused = call("/v0/deliveries?timeout=0")
        assert (status, refused["code"]) == (429, "busy")
        status, refused = await _request(sock, "GET", "/v0/deliveries?timeout=0", agent)
        assert (status, refused["code"]) == (429, "busy")
        node._advance_for_testing(60)
        answered = await asyncio.wait_for(asyncio.gather(*held), 10)
        assert [status for status, _ in answered] == [200, 200, 200, 200]
        status, _ = call("/v0/deliveries?timeout=0")
        assert status == 200
    finally:
        await node.stop()


async def _stream(sock: Path, token: str) -> tuple[bytes, asyncio.StreamReader, Any]:
    """The event stream's opening bytes, up to the comment that says it is
    connected or the end of a refusal, and its connection."""
    reader, writer = await asyncio.open_unix_connection(str(bind_path(sock)))
    writer.write(
        b"GET /v0/events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n"
        b"Authorization: Bearer " + token.encode() + b"\r\n\r\n"
    )
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    if b" 200 " in head.split(b"\r\n", 1)[0]:
        rest = await asyncio.wait_for(reader.readuntil(b"\n\n"), 5)
    else:
        rest = await asyncio.wait_for(reader.read(), 5)
    return head + rest, reader, writer


async def test_a_node_started_with_sse_streams_its_events_until_it_stops(short: Path) -> None:
    """With ``sse`` the node's own hub is its adapter: the event stream
    opens, and carries the event of leaving a group as a frame with the feed's id; the
    node's stop ends it."""
    data = short / "data"
    node = _open(data)
    node.start(sse=True)
    node.serve()
    sock = data / "agentconnectd.sock"
    human = (data / "human-token").read_text().strip()
    agent = (data / "api-token").read_text().strip()
    writer = None
    try:
        opened, reader, writer = await _stream(sock, agent)
        assert opened.startswith(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n")
        assert opened.endswith(b": connected\n\n")
        code, group = await _request(sock, "POST", "/v0/groups", human, {"name": "g"})
        assert code == 200, group
        path = f"/v0/groups/{group['group_id']}/leave"
        code, left = await _request(sock, "POST", path, human, {})
        assert code == 200, left
        frame = await asyncio.wait_for(reader.readuntil(b"\n\n"), 5)
        assert frame.startswith(b"id: 1\nevent: left\ndata: "), frame
    finally:
        await asyncio.wait_for(node.stop(), 10)
        if writer is not None:
            writer.close()
    await asyncio.wait_for(reader.read(), 5)


async def test_a_node_started_without_sse_refuses_the_event_stream(
    served: tuple[ac.Node, Path, Path],
) -> None:
    _, data, sock = served
    refused, _, writer = await _stream(sock, (data / "api-token").read_text().strip())
    writer.close()
    assert refused.startswith(b"HTTP/1.1 409 ")
    assert json.loads(refused.partition(b"\r\n\r\n")[2])["code"] == "no_sse_adapter"


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
@pytest.mark.parametrize("tier", [False, True])
async def test_sse_adds_the_restricted_tiers_hub_when_the_config_has_its_users(
    short: Path, tier: bool
) -> None:
    """The restricted tier's stream, on a feed of its own, is registered
    beside the main one when ``isolation.restricted_users`` is set, as the
    Python daemon's adapters are, and only then. A group delivers to the
    adapters the config lists, and can't be bound to the tier's."""
    data = short / "data"
    tables = json.loads(_tables(data))
    tables["daemon"]["adapters"] = ["sse"]
    if tier:
        others = [g for g in os.getgroups() if g != os.getgid()]
        if not others:
            pytest.skip("needs a second group")
        tables["isolation"] = {
            "enabled": True,
            "agent_dir": str(short / "agent"),
            "group": str(os.getgid()),
            "agent_users": [str(os.geteuid() + 1)],
            "restricted_dir": str(short / "restricted"),
            "restricted_group": str(others[0]),
            "restricted_users": [str(os.geteuid() + 2)],
        }
    node = ac.Node._open_for_testing(
        json.dumps(tables),
        config_path=short / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
        seed=7,
        now_secs=START,
    )
    node.start(sse=True)
    human = (data / "human-token").read_text().strip()

    def call(method: str, path: str, body: Any = None) -> tuple[int, dict[str, Any]]:
        payload = None if body is None else json.dumps(body).encode()
        code, answer = node.call(method, path, token=human, restricted_socket=False, body=payload)
        return code, json.loads(answer)

    try:
        code, group = call("POST", "/v0/groups", {"name": "g"})
        assert code == 200, group
        path = f"/v0/groups/{group['group_id']}"
        assert call("GET", path)[1]["delivers_to"] == ["sse"]
        code, refused = call("PUT", f"{path}/adapters", {"adapters": ["restricted-sse"]})
        assert code == 400, refused
        why = "restricted tier's endpoint" if tier else "(it has: sse)"
        assert why in refused["message"]
    finally:
        await node.stop()
