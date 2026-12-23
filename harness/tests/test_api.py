"""The local control API over its Unix socket, and the CLI that reads it."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import select
import shutil
import signal
import socket
import ssl
import stat
import tempfile
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
import pytest_asyncio
from typer.testing import CliRunner

from agentconnect import daemon as daemon_host
from agentconnect.api_tls import CERT_FILE, FINGERPRINT_FILE, LIFETIME, RENEW_BEFORE, read_pin
from agentconnect.apiclient import ApiClient, ApiClientError
from agentconnect.cli import app
from agentconnect.clock import FakeClock, SystemClock
from agentconnect.config import Config
from agentconnect.mcp.backend import AttachBackend, OwnerGoneError, ToolError
from agentconnect.runtime import api as api_module
from agentconnect.runtime.api import EVICT_AFTER, ApiServer
from agentconnect.sockets import local_async_tcp_transport
from agentconnect_harness.a2a_agents import AgentServer, HelloWorldExecutor
from agentconnect_harness.cli import run_cli
from agentconnect_harness.cluster import WAIT, Cluster, Node, api_token
from agentconnect_harness.limits import MAX_PENDING, MAX_PENDING_HARD
from agentconnect_harness.relay import on_free_port
from agentconnect_harness.rust_node import POLL, ApiClock, RustNode
from agentconnect_sdk import AgentConnect, AgentConnectError

pytestmark = pytest.mark.rust_wired

# What the rust node doesn't do yet, for the scenarios that wait on it. Each
# such scenario stops at the point it needs it (``lacks``), so its expected
# failure on the rust host is the one its mark names.
NO_LIMITS = (
    "the rust node's API server takes its connection limits and timeouts from constants a "
    "test can't set"
)
LIMITS = pytest.mark.rust_pending(NO_LIMITS)
#: `agentconnect daemon run` itself, on the node it starts: the cluster's only
#: gives the configuration.
DAEMON_RUN = pytest.mark.hosts("daemon", "embedded")


class RustNodeLacksError(Exception):
    """What a scenario needs and the rust node doesn't do yet."""


def lacks(cluster: Cluster, what: str) -> None:
    """Stop the scenario here on the rust host, which lacks ``what``: the
    failure its ``rust_pending`` mark expects, rather than a later one."""
    if cluster.host == "rust":
        raise RustNodeLacksError(what)


OVER = ["unix", "tcp"]


class Api:
    def __init__(self, node: Node, server: ApiServer) -> None:
        self.node, self.server = node, server
        self.transport = httpx.AsyncHTTPTransport(uds=str(server.address))

    async def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        scope: str | None = "agent",
        raw: bytes | None = None,
    ) -> tuple[int, Any]:
        headers = {}
        if scope is not None:
            headers["authorization"] = f"Bearer {api_token(self.server, scope)}"
        async with httpx.AsyncClient(transport=self.transport, base_url="http://ac") as c:
            resp = await c.request(method, path, json=body, content=raw, headers=headers)
        return resp.status_code, resp.json()


class NodeApi:
    """A node's local API over its socket, on either runtime: the node
    serves it (``serve_api``), and the tokens are read from its files."""

    def __init__(self, node: Node) -> None:
        self.node = node
        self.address = node.socket
        self.transport = httpx.AsyncHTTPTransport(uds=str(self.address))

    async def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        scope: str | None = "agent",
        raw: bytes | None = None,
    ) -> tuple[int, Any]:
        headers = {}
        if scope is not None:
            token = self.node.token(scope) if scope in ("agent", "human") else scope
            headers["authorization"] = f"Bearer {token}"
        async with httpx.AsyncClient(transport=self.transport, base_url="http://ac") as c:
            resp = await c.request(method, path, json=body, content=raw, headers=headers)
        return resp.status_code, resp.json()


async def served(cluster: Cluster, name: str, auto_approve: bool) -> NodeApi:
    """A node serving its local API on its socket, on the cluster's host."""
    return NodeApi(await cluster.node(name, auto_approve=auto_approve, serve_api=True))


def data_dir(node: Node) -> Path:
    """Where the node keeps its state, its token files among it."""
    return node.data_dir if isinstance(node, RustNode) else node.config.data_dir


async def until_api(check: Callable[[], Awaitable[bool]]) -> None:
    """Until ``check`` holds, read again every so often: a check that reads
    a Python node's API is answered on this loop, so it can't be a wait's
    predicate."""

    async def loop() -> None:
        while not await check():  # noqa: ASYNC110 - no pulse on a rust node
            await asyncio.sleep(POLL)

    await asyncio.wait_for(loop(), WAIT)


@pytest_asyncio.fixture
async def sockdir() -> AsyncIterator[Path]:
    # Unix socket paths are limited to ~100 bytes; pytest's tmp paths can be longer.
    d = Path(tempfile.mkdtemp(prefix="ac-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


async def until(predicate: Callable[[], bool]) -> None:
    """Poll (yielding to the loop): the server's connection handlers run
    on this loop and announce nothing."""

    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - nothing to wait on
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), WAIT)


async def serve(cluster: Cluster, name: str, sockdir: Path, auto_approve: bool) -> Api:
    node = await cluster.node(name, auto_approve=auto_approve)
    node.config = node.config.with_overrides(api_socket=sockdir / f"{name}.sock")
    node.daemon.config = node.config
    server = ApiServer(node.daemon)
    await server.start()
    return Api(node, server)


def _leave_socket(path: Path) -> None:
    """A socket nothing listens on, as a daemon that crashed leaves it."""
    left = socket.socket(socket.AF_UNIX)
    left.bind(str(path))
    left.close()


async def test_a_file_at_the_socket_path_is_not_replaced(cluster: Cluster, sockdir: Path) -> None:
    # Only a stale socket is removed at start: any other file there stays,
    # and the API doesn't start.
    node = await cluster.node("f", auto_approve=False)
    if isinstance(node, RustNode):  # it serves as it starts, and a stop removes the directory
        await node.stop()
        node.socket.parent.mkdir(mode=0o700)
        node.socket.write_text("keep me", encoding="utf-8")
        with pytest.raises(FileExistsError, match="not a socket"):
            await node.start()
        assert node.socket.read_text(encoding="utf-8") == "keep me"
        await node.stop()
        node.socket.parent.mkdir(mode=0o700)
        _leave_socket(node.socket)
        await node.start()
        assert stat.S_ISSOCK(node.socket.lstat().st_mode)
        assert (await node.status())["identity"] == node.me
        return
    path = sockdir / "f.sock"
    path.write_text("keep me", encoding="utf-8")
    node.config = node.config.with_overrides(api_socket=path)
    node.daemon.config = node.config
    with pytest.raises(FileExistsError, match="not a socket"):
        await ApiServer(node.daemon).start()
    assert path.read_text(encoding="utf-8") == "keep me"
    # A socket left behind by a daemon that crashed is replaced.
    path.unlink()
    _leave_socket(path)
    server = ApiServer(node.daemon)
    await server.start()
    try:
        assert stat.S_ISSOCK(path.lstat().st_mode)
        info = await asyncio.to_thread(ApiClient(node.daemon.config).request, "GET", "/v0/status")
        assert info["identity"] == node.me
    finally:
        await server.stop()


async def test_api_drives_the_one_to_one_lifecycle(cluster: Cluster) -> None:  # noqa: PLR0915
    alice = await served(cluster, "alice", auto_approve=False)
    bob = await served(cluster, "bob", auto_approve=True)
    assert stat.S_IMODE(os.stat(str(alice.address)).st_mode) == 0o600
    for token_file in ("api-token", "human-token"):
        assert stat.S_IMODE(os.stat(data_dir(alice.node) / token_file).st_mode) == 0o600

    status, created = await alice.call("POST", "/v0/groups", {"name": "Ops", "purpose": "Deploys"})
    assert status == 200
    gid = created["group_id"]
    await alice.node.idle()
    status, invite = await alice.call("POST", f"/v0/groups/{gid}/invites", {"ttl_secs": 3600})
    assert status == 200
    status, meta = await bob.call("POST", "/v0/invites/inspect", {"url": invite["url"]})
    assert meta["meta"]["purpose"] == "Deploys"
    status, accepted = await bob.call(
        "POST", "/v0/invites/accept", {"url": invite["url"], "display_name": "bob"}
    )
    assert accepted["status"] == "pending"

    async def one_request() -> bool:
        return len((await alice.node.api("GET", "/v0/approvals"))["approvals"]) == 1

    await until_api(one_request)
    status, listed = await alice.call("GET", "/v0/approvals", scope="human")
    (req,) = listed["approvals"]
    assert req["display_name_verified"] is False
    # Approval is human-only: the agent token is refused.
    status, err = await alice.call("POST", f"/v0/approvals/{req['request_id']}/approve")
    assert (status, err["code"]) == (403, "human_only")
    status, _ = await alice.call(
        "POST", f"/v0/approvals/{req['request_id']}/approve", scope="human"
    )
    assert status == 200
    await bob.node.wait(lambda: bob.node.has_group(gid))
    await cluster.settle(gid, 1)

    _, info_a = await alice.call("GET", f"/v0/groups/{gid}")
    _, info_b = await bob.call("GET", f"/v0/groups/{gid}")
    assert "sas" not in info_a
    assert "sas" not in info_b
    assert {m["role"] for m in info_a["members"]} == {"owner", "member"}
    status, err = await alice.call("POST", f"/v0/groups/{gid}/members/{bob.node.me}/verify", {})
    assert status == 403
    path = f"/v0/groups/{gid}/members/{bob.node.me}/verify"
    status, err = await alice.call("POST", path, {"verified": True}, scope="human")
    assert (status, err["code"]) == (400, "bad_request")  # which run was compared?
    # The old answer for a group-wide code is refused, never mapped (SPEC 11.8).
    old = {"verified": True, "epoch": info_a["epoch"]}
    status, err = await alice.call("POST", path, old, scope="human")
    assert (status, err["code"]) == (400, "bad_request")
    # A SAS run: both humans start their side, the agent token can't.
    start_a = f"/v0/groups/{gid}/members/{bob.node.me}/sas"
    start_b = f"/v0/groups/{gid}/members/{alice.node.me}/sas"
    status, err = await alice.call("POST", start_a, {})
    assert (status, err["code"]) == (403, "human_only")
    status, run_a = await alice.call("POST", start_a, {}, scope="human")
    assert (status, run_a["state"]) == (200, "waiting")
    status, err = await alice.call("POST", start_a, {}, scope="human")
    assert (status, err["code"]) == (409, "conflict")  # one run per pair at a time
    status, run_b = await bob.call("POST", start_b, {}, scope="human")
    assert status == 200
    view = f"/v0/groups/{gid}/sas/runs/"

    async def done(caller: NodeApi, run: str) -> dict[str, Any]:
        async def ended() -> bool:
            state = (await caller.node.api("GET", view + run))["state"]
            return state in ("done", "aborted")

        await until_api(ended)
        _, seen = await caller.call("GET", view + run, scope="human")
        return dict(seen)

    seen_a, seen_b = await done(alice, run_a["run"]), await done(bob, run_b["run"])
    assert seen_a["state"] == seen_b["state"] == "done"
    assert seen_a["sas"] == seen_b["sas"]
    assert seen_a["labels"] == {"self": seen_b["labels"]["peer"], "peer": seen_b["labels"]["self"]}
    status, err = await alice.call("GET", view + run_a["run"])
    assert (status, err["code"]) == (403, "human_only")
    status, err = await alice.call("POST", path, {"verified": True, "run": "nope"}, scope="human")
    assert (status, err["code"]) == (404, "not_found")
    shown = {"verified": True, "run": run_a["run"]}
    status, done_ = await alice.call("POST", path, shown, scope="human")
    assert done_ == {"verified": True}
    _, info_a = await alice.call("GET", f"/v0/groups/{gid}")
    assert info_a["trust_state"]["verified_members"] == 1

    status, sent = await alice.call("POST", f"/v0/groups/{gid}/messages", {"text": "hello"})
    assert status == 200
    assert sent["msg_id"]
    assert await bob.node.wait_texts(gid, 1) == ["hello"]
    # The agent token sends as the agent (SPEC 7.2, 10.3)...
    assert bob.node.adapter.deliveries[0].origin == "agent"
    assert bob.node.adapter.deliveries[0].hop == 1
    # ...even if the query string claims otherwise...
    status, _ = await alice.call("POST", f"/v0/groups/{gid}/messages?_scope=human", {"text": "x"})
    # ...and can't send the human-only control.resume (SPEC 7.3).
    status, err = await alice.call(
        "POST", f"/v0/groups/{gid}/messages", {"kind": "control.resume", "body": {}}
    )
    assert (status, err["code"]) == (403, "human_only")
    status, resumed = await alice.call(
        "POST",
        f"/v0/groups/{gid}/messages",
        {"kind": "control.resume", "body": {}},
        scope="human",
    )
    assert status == 200
    await bob.node.wait_texts(gid, 2)
    # It reaches the peer on every host: its audit log keeps it, inbound.
    await bob.node.wait(
        lambda: any(
            r["msg_id"] == resumed["msg_id"] and r["direction"] == "in" for r in bob.node.audit()
        )
    )
    if bob.node.host != "rust":
        # A control reaches the agent as context. The rust host's recorder
        # reads the node's MCP queue, which acknowledges a control without
        # queueing it (runtime/src/delivery_queue.rs), so only a recording
        # adapter shows its origin and hop; the node's own handling of a
        # received human resume is pinned by runtime/src/make.rs's loop
        # guard reset.
        await bob.node.adapter.wait_for(
            lambda: any(d.kind == "control.resume" for d in bob.node.adapter.deliveries)
        )
        resume = next(d for d in bob.node.adapter.deliveries if d.kind == "control.resume")
        assert (resume.origin, resume.hop) == ("human", 0)
    assert [d.origin for d in bob.node.adapter.deliveries if d.kind == "a2a.message"] == [
        "agent",
        "agent",
    ]
    bob.node.adapter.deliveries.clear()
    status, sent = await bob.call(
        "POST", f"/v0/groups/{gid}/messages", {"body": {"data": 1}, "to": [alice.node.me]}
    )
    await alice.node.adapter.wait_for(lambda: len(alice.node.adapter.deliveries) == 1)

    _, groups = await bob.call("GET", "/v0/groups")
    assert [g["group_id"] for g in groups["groups"]] == [gid]
    _, events = await bob.call("GET", "/v0/events?after=0")
    assert "joined" in {e["type"] for e in events["events"]}
    _, status_info = await bob.call("GET", "/v0/status")
    assert status_info["relay"]["connected"]

    status, left = await bob.call("POST", f"/v0/groups/{gid}/leave")
    assert left == {"status": "leaving"}
    status, invite2 = await alice.call("POST", f"/v0/groups/{gid}/invites", {})
    status, revoked = await alice.call("DELETE", f"/v0/invites/{invite2['invite_id']}")
    assert revoked == {"revoked": invite2["invite_id"]}
    status, _rejected = await alice.call("POST", "/v0/approvals/nope/reject", scope="human")
    assert status == 404


ERRORS = [
    ("GET", "/v0/status", None, None, 401, "auth_failed"),
    ("GET", "/v0/status", None, "wrong", 401, "auth_failed"),
    ("GET", "/v0/nothing", None, "agent", 404, "not_found"),
    ("PUT", "/v0/status", None, "agent", 405, "method_not_allowed"),
    ("POST", "/v0/groups", {"name": 3}, "agent", 400, "bad_request"),
    ("POST", "/v0/groups/x/invites", {"ttl_secs": "long"}, "agent", 400, "bad_request"),
    ("POST", "/v0/groups/x/invites", {"inviter_name": 1}, "agent", 400, "bad_request"),
    ("POST", "/v0/groups/x/invites", {}, "agent", 404, "not_found"),
    (
        "POST",
        "/v0/invites/accept",
        {"url": "x", "display_name": 1},
        "agent",
        400,
        "bad_request",
    ),
    ("POST", "/v0/invites/inspect", {"url": "nope"}, "agent", 400, "bad_request"),
    ("POST", "/v0/groups/x/messages", {"body": [1]}, "agent", 400, "bad_request"),
    ("POST", "/v0/groups/x/messages", {"text": "t", "to": "all"}, "agent", 400, "bad_request"),
    (
        "POST",
        "/v0/groups/x/messages",
        {"text": "t", "reply_to": "m"},
        "agent",
        400,
        "bad_request",
    ),
    (
        "POST",
        "/v0/groups/x/messages",
        {"text": "t", "addressee": [1]},
        "agent",
        400,
        "bad_request",
    ),
    (
        "POST",
        "/v0/groups/x/messages",
        {"text": "t", "instance": 5},
        "human",
        400,
        "bad_request",
    ),
    ("POST", "/v0/groups/x/invites", {"instance": 5}, "human", 400, "bad_request"),
    ("POST", "/v0/groups/x/messages", {"text": "t"}, "agent", 404, "not_found"),
    ("POST", "/v0/groups/x/members/y/verify", {"verified": "yes"}, "human", 400, "bad_request"),
    ("POST", "/v0/approvals/nope/approve", None, "human", 404, "not_found"),
    ("PUT", "/v0/groups/x/adapters", {"adapters": None}, "agent", 403, "human_only"),
    ("PUT", "/v0/groups/x/adapters", {"adapters": None}, "human", 404, "not_found"),
    ("PUT", "/v0/groups/x/adapters", {"adapters": "recording"}, "human", 400, "bad_request"),
    ("PUT", "/v0/groups/x/adapters", {}, "human", 400, "bad_request"),
    ("POST", "/v0/groups/x/members/y/sas", {"instance": 5}, "human", 400, "bad_request"),
    (
        "POST",
        "/v0/groups/x/members/y/sas",
        {"acknowledge": "yes"},
        "human",
        400,
        "bad_request",
    ),
    (
        "POST",
        "/v0/groups/x/sas/runs/r/labels",
        {"self": 1, "peer": "b"},
        "human",
        400,
        "bad_request",
    ),
    ("POST", "/v0/listing/withdraw", {"force": "yes"}, "human", 400, "bad_request"),
]


@pytest.mark.parametrize(("method", "path", "body", "token", "status", "code"), ERRORS)
async def test_api_errors(  # noqa: PLR0913, PLR0917
    cluster: Cluster,
    method: str,
    path: str,
    body: Any,
    token: str | None,
    status: int,
    code: str,
) -> None:
    api = await served(cluster, "e", auto_approve=False)
    got, err = await api.call(method, path, body, scope=token)
    assert (got, err["code"]) == (status, code)


async def test_the_human_pins_a_groups_adapters(cluster: Cluster) -> None:
    api = await served(cluster, "p", auto_approve=False)
    gid = await api.node.create_group("Pins", "Adapters")
    await api.node.idle()
    path = f"/v0/groups/{gid}/adapters"
    # The node's own adapter: the recording one on a Python host, the
    # delivery queue on a rust node.
    (own,) = (await api.node.api("GET", f"/v0/groups/{gid}"))["delivers_to"]
    if api.node.host != "rust":
        assert own == "recording"
    status, out = await api.call("PUT", path, {"adapters": [own]}, "human")
    assert (status, out) == (
        200,
        {"group_id": gid, "adapters": [own], "delivers_to": [own]},
    )
    status, info = await api.call("GET", f"/v0/groups/{gid}")
    assert (info["adapters"], info["delivers_to"]) == ([own], [own])
    status, err = await api.call("PUT", path, {"adapters": ["webhook"]}, "human")
    assert (status, err["code"]) == (400, "bad_request")
    assert "webhook" in err["message"]
    status, err = await api.call("PUT", path, {"adapters": []}, "human")
    assert (status, err["code"]) == (400, "bad_request")
    status, out = await api.call("PUT", path, {"adapters": None}, "human")
    assert (status, out["adapters"], out["delivers_to"]) == (200, None, [own])


async def test_api_checks_the_instance_hint(cluster: Cluster) -> None:
    """SPEC 9.4: an instance id, 16 lowercase hex, on a kind that triggers;
    either token. An id the group doesn't have is sent anyway."""
    api = await served(cluster, "h", auto_approve=False)
    gid = await api.node.create_group("Hints", "Instance hints")
    await api.node.idle()
    path = f"/v0/groups/{gid}/messages"
    mine = (await api.node.status())["instance_id"]
    for scope in ("agent", "human"):
        for bad in (5, "XYZ", "A" + mine[1:], mine[:15], mine + "\n"):
            status, err = await api.call("POST", path, {"text": "t", "instance": bad}, scope)
            assert (status, err["code"]) == (400, "bad_request"), bad
        body = {"messageId": "m", "parts": [{"text": "t"}], "metadata": {"instance": "XYZ"}}
        status, err = await api.call("POST", path, {"body": body}, scope)
        assert (status, err["code"]) == (400, "bad_request")
        pause = {"body": {"reason": "human"}, "kind": "control.pause", "instance": mine}
        status, err = await api.call("POST", path, pause, scope)
        assert (status, err["code"]) == (400, "bad_request")
        nobody = "0" * 16 if mine != "0" * 16 else "1" * 16
        status, sent = await api.call("POST", path, {"text": "t", "instance": nobody}, scope)
        assert (status, sent["status"]) == (200, "queued")


async def test_api_rejects_malformed_http(cluster: Cluster) -> None:
    api = await served(cluster, "m", auto_approve=False)
    assert (await api.call("POST", "/v0/groups", raw=b"{not json"))[0] == 400
    assert (await api.call("POST", "/v0/groups", raw=b"[1]"))[0] == 400

    async def raw(data: bytes) -> bytes:
        reader, writer = await asyncio.open_unix_connection(str(api.address))
        writer.write(data)
        await writer.drain()
        out = await reader.read()
        writer.close()
        return out

    assert b" 400 " in await raw(b"GARBAGE\r\n\r\n")
    assert b" 413 " in await raw(b"POST /v0/groups HTTP/1.1\r\ncontent-length: 99999999\r\n\r\n")
    huge = b"GET /v0/status HTTP/1.1\r\n" + b"x: y\r\n" * 4000 + b"\r\n"
    if api.node.host != "rust":
        assert b" 400 " in await raw(huge)
        return
    # The rust node reads a head no further than its limit, then answers and
    # closes (deliberate): the client still writing it sees the connection
    # end, the answer or a reset, never a hang. The server goes on answering.
    with contextlib.suppress(ConnectionResetError, BrokenPipeError):
        await asyncio.wait_for(raw(huge), WAIT)
    assert (await api.call("GET", "/v0/status"))[0] == 200


@dataclass
class Listening:
    """A node's API server, on either runtime."""

    node: Node
    port: int = 0  # 0: on its socket
    # The Python daemon's server, whose state its scenarios read; ``None`` on
    # the rust host, whose server shows only what a client sees.
    server: ApiServer | None = None
    # What the server's certificate is dated and renewed by. A rust node's
    # deadlines and waits follow it too, so none passes unless the scenario
    # says so; a Python server's are patched.
    clock: FakeClock | ApiClock | None = None

    @property
    def data_dir(self) -> Path:
        return data_dir(self.node)

    @property
    def address(self) -> str:
        """Its socket's path."""
        return str(self.node.socket if self.server is None else self.server.address)

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def token(self, scope: str = "human") -> str:
        return self.node.token(scope)

    def auth(self, scope: str) -> dict[str, str]:
        return {"authorization": f"Bearer {self.token(scope)}"}

    def config(self, port: int | None = None) -> Config:
        """The config a client of this node reads, or of ``port`` in its
        place."""
        return Config(
            relay_url=self.node.proxy.url,
            relay_host="relay.example.org",  # no client of the local API uses it
            data_dir=self.data_dir,
            api_tcp_port=self.port if port is None else port,
        )

    def waited(self) -> None:
        """Every open connection has now waited ``EVICT_AFTER``, on the rust
        host; a scenario patches it away on the Python ones."""
        if isinstance(self.clock, ApiClock):
            self.clock.advance(EVICT_AFTER)

    async def stop(self) -> None:
        """Stop serving: a rust node stops with its server."""
        await (self.node.stop() if self.server is None else self.server.stop())


async def tcp_api(cluster: Cluster, name: str) -> Listening:
    """A node serving its local API on a free loopback TCP port."""
    if cluster.host == "rust":

        async def serving(port: int) -> Listening:
            node = await cluster.node(name, api_tcp_port=port, drive_api_clock=True)
            assert isinstance(node, RustNode)
            return Listening(cast("Node", node), port, clock=node.api_clock)

        return await on_free_port(serving)
    node = await cluster.node(name)
    cert_clock = FakeClock(SystemClock().now())

    async def start(port: int) -> Listening:
        node.daemon.config = node.config.with_overrides(api_tcp_port=port)
        server = ApiServer(node.daemon, cert_clock=cert_clock)
        await server.start()
        assert server.address == f"https://127.0.0.1:{port}"
        return Listening(node, port, server, cert_clock)

    return await on_free_port(start)


async def unix_api(
    cluster: Cluster, name: str, sockdir: Path, *, auto_approve: bool = False
) -> Listening:
    """A node serving its local API on its socket."""
    if cluster.host == "rust":
        node = await cluster.node(name, auto_approve=auto_approve, drive_api_clock=True)
        assert isinstance(node, RustNode)
        return Listening(cast("Node", node), clock=node.api_clock)
    api = await serve(cluster, name, sockdir, auto_approve=auto_approve)
    return Listening(api.node, server=api.server)


async def test_api_over_loopback_tcp_and_cli_status(cluster: Cluster) -> None:
    api = await tcp_api(cluster, "t")
    me = api.node.me
    # Plain HTTP gets no answer: the port speaks TLS only.
    reader, writer = await asyncio.open_connection("127.0.0.1", api.port)
    writer.write(b"GET /v0/status HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n")
    await writer.drain()
    assert b"HTTP/1.1" not in await asyncio.wait_for(reader.read(), WAIT)
    writer.close()
    # A stock client that trusts only the certificate file, as curl --cacert.
    cacert = ssl.create_default_context(cafile=api.data_dir / CERT_FILE)
    async with httpx.AsyncClient(verify=cacert, trust_env=False) as c:
        resp = await c.get(f"{api.url}/v0/status", headers=api.auth("agent"))
    assert resp.status_code == 200
    client = ApiClient(api.config())
    info = await asyncio.to_thread(client.request, "GET", "/v0/status")
    assert info["identity"] == me
    with pytest.raises(ApiClientError, match="not_found"):
        await asyncio.to_thread(client.request, "GET", "/v0/nope")
    cfg_file = api.data_dir / "config.toml"
    cfg_file.write_text(
        f'[relay]\nurl = "{api.node.proxy.url}"\n[daemon]\ndata_dir = "{api.data_dir}"\n'
        f"[api]\ntcp_port = {api.port}\n",
        encoding="utf-8",
    )
    result = await asyncio.to_thread(run_cli, ["status", "--config", str(cfg_file)])
    assert result.exit_code == 0, result.output
    assert "fingerprint" in result.stdout
    result = await asyncio.to_thread(run_cli, ["status", "--json", "--config", str(cfg_file)])
    assert me in result.stdout
    await api.stop()
    result = await asyncio.to_thread(run_cli, ["status", "--config", str(cfg_file)])
    assert result.exit_code == 5
    assert "cannot reach" in result.output


def _served_fingerprint(port: int) -> str:
    """The SHA-256 of the certificate the server on ``port`` presents,
    whatever its dates."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_NONE  # only to look at the certificate
    with (
        socket.create_connection(("127.0.0.1", port)) as raw,
        ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls,
    ):
        der = tls.getpeercert(True)
    assert der is not None
    return hashlib.sha256(der).hexdigest()


async def test_the_tcp_certificate_is_renewed_while_running(cluster: Cluster) -> None:
    api = await tcp_api(cluster, "renew")
    clock = api.clock
    assert clock is not None
    pin_file = api.data_dir / FINGERPRINT_FILE
    first = pin_file.read_text(encoding="ascii").strip()
    assert await asyncio.to_thread(_served_fingerprint, api.port) == first
    await until(lambda: clock.sleepers == 1)
    clock.advance(LIFETIME - RENEW_BEFORE)
    await until(lambda: clock.sleepers == 1)  # the next renewal waits
    second = pin_file.read_text(encoding="ascii").strip()
    assert second != first
    # New handshakes present the new certificate.
    assert await asyncio.to_thread(_served_fingerprint, api.port) == second
    await until(lambda: clock.sleepers == 1)
    await api.stop()
    assert clock.sleepers == 0


async def test_a_failed_renewal_keeps_the_certificate_and_is_tried_again(
    cluster: Cluster, capsys: pytest.CaptureFixture[str]
) -> None:
    api = await tcp_api(cluster, "retry")
    clock = api.clock
    assert clock is not None
    pin_file = api.data_dir / FINGERPRINT_FILE
    first = pin_file.read_text(encoding="ascii").strip()
    await until(lambda: clock.sleepers == 1)
    # A file that isn't private: the renewal refuses to go on with it.
    pin_file.chmod(0o644)
    clock.advance(LIFETIME - RENEW_BEFORE)
    await until(lambda: clock.sleepers == 1)
    # The renewal failed: still serving the old certificate, retried later.
    assert pin_file.read_text(encoding="ascii").strip() == first
    assert await asyncio.to_thread(_served_fingerprint, api.port) == first
    if api.server is not None:  # a rust node's log isn't this process's stderr
        assert "api_tls_renewal_failed" in capsys.readouterr().err
    pin_file.chmod(0o600)
    await until(lambda: clock.sleepers == 1)  # the look at the certificate is over
    clock.advance(api_module.RENEW_RETRY_SECS)
    await until(lambda: clock.sleepers == 1)
    assert pin_file.read_text(encoding="ascii").strip() != first
    await api.stop()


async def test_cli_errors(tmp_path: Path) -> None:
    runner = CliRunner()
    bad = tmp_path / "bad.toml"
    bad.write_text('[relay]\nurl = "http://x"\n', encoding="utf-8")
    assert runner.invoke(app, ["status", "--config", str(bad)]).exit_code == 2
    empty = tmp_path / "ok.toml"
    empty.write_text(f'[daemon]\ndata_dir = "{tmp_path / "none"}"\n', encoding="utf-8")
    result = runner.invoke(app, ["status", "--config", str(empty)])
    assert result.exit_code == 5
    assert "cannot reach the daemon" in result.output


async def _started(cfg: Config) -> asyncio.Task[None]:
    """`agentconnect daemon run` in this process, once it is up: its signal
    handlers are installed when `ready` is set. A daemon that fails to
    start, or isn't up in 10 s, fails the test here, so no SIGTERM goes out
    under the default handler, which would end the process (the xdist
    worker)."""
    ready = asyncio.Event()
    task = asyncio.create_task(daemon_host.serve(cfg, ready))
    up = asyncio.create_task(ready.wait())
    await asyncio.wait({task, up}, timeout=10, return_when=asyncio.FIRST_COMPLETED)
    up.cancel()
    if ready.is_set():
        return task
    if task.done():
        task.result()  # why it didn't start
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    pytest.fail("the daemon was not up in 10 s")


async def _signalled(task: asyncio.Task[None]) -> None:
    """Stop the daemon as a user would: SIGTERM to the process."""
    if not task.done():
        os.kill(os.getpid(), signal.SIGTERM)
    await asyncio.wait_for(task, 10)


@DAEMON_RUN
async def test_daemon_run_serves_until_signalled(cluster: Cluster, sockdir: Path) -> None:
    cfg = (await cluster.node("seed")).config.with_overrides(
        data_dir=cluster.tmp / "run",
        api_socket=sockdir / "run.sock",
        keystore="file",
        default_adapter="none",
    )
    sock = sockdir / "run.sock"
    task = await _started(cfg)
    try:
        info = await asyncio.to_thread(ApiClient(cfg).request, "GET", "/v0/status")
        assert info["keystore"] == "file"
    finally:
        await _signalled(task)
    assert not sock.exists()


@DAEMON_RUN
async def test_daemon_run_starts_the_a2a_adapter(cluster: Cluster, sockdir: Path) -> None:
    agent = AgentServer(HelloWorldExecutor(), "local")
    await agent.start()
    try:
        seed = (await cluster.node("seed")).config

        async def run(port: int) -> tuple[Config, asyncio.Task[None]]:
            cfg = seed.with_overrides(
                data_dir=cluster.tmp / "run-a2a",
                api_socket=sockdir / "a2a.sock",
                keystore="file",
                default_adapter="none",
                a2a_local_agent_url=agent.url,
                a2a_facade_port=port,
            )
            return cfg, await _started(cfg)

        cfg, task = await on_free_port(run)
        port = cfg.a2a_facade_port
        try:
            token_file = cfg.data_dir / "a2a-facade-token"
            assert token_file.stat().st_mode & 0o077 == 0
            token = token_file.read_text(encoding="ascii").strip()
            url = f"http://127.0.0.1:{port}/g/abc/.well-known/agent-card.json"
            async with httpx.AsyncClient() as http:
                card = await http.get(url, headers={"Authorization": f"Bearer {token}"})
            assert card.status_code == 200
        finally:
            await _signalled(task)
    finally:
        await agent.stop()


@LIMITS
async def test_api_hardening(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lacks(cluster, NO_LIMITS)
    api = await serve(cluster, "h", sockdir, auto_approve=False)
    addr = str(api.server.address)
    # The first connection must still be waiting when the test looks for it, and
    # on a slow runner a stall of the loop can be longer than a short timeout: it
    # gets a long one, and only the second, whose 408 the test waits for, a short one.
    monkeypatch.setattr("agentconnect.runtime.api.HEADER_TIMEOUT", 60.0)
    monkeypatch.setattr("agentconnect.runtime.api.MAX_PENDING", 1)
    monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 0)
    reader, writer = await asyncio.open_unix_connection(addr)
    writer.write(b"GET /v0/status HTTP/1.1\r\n")
    await writer.drain()
    try:
        await until(lambda: len(api.server._pending) == 1)
    except TimeoutError:
        pytest.fail(f"the first connection was never pending: {len(api.server._pending)} are")
    monkeypatch.setattr("agentconnect.runtime.api.HEADER_TIMEOUT", 0.3)
    # A connection that hasn't sent its request yet gives way to a new one
    # when no room is left (503)...
    r2, w2 = await asyncio.open_unix_connection(addr)
    w2.write(b"GET /v0/status HTTP/1.1\r\n")
    await w2.drain()
    assert b" 503 " in await reader.read()
    writer.close()
    # ...and one that doesn't send its headers in time is cut off (408).
    assert b" 408 " in await r2.read()
    w2.close()
    await api.server.stop()
    # The socket path must not be some other file.
    other = sockdir / "not-a-socket"
    other.write_text("keep me", encoding="utf-8")
    api.node.daemon.config = api.node.config.with_overrides(api_socket=other)
    with pytest.raises(FileExistsError, match="not a socket"):
        await ApiServer(api.node.daemon).start()
    assert other.read_text(encoding="utf-8") == "keep me"
    # Token files must stay private.
    token = api.node.config.data_dir / "api-token"
    token.chmod(0o644)
    with pytest.raises(PermissionError, match="0600"):
        ApiServer(api.node.daemon)


async def test_tcp_api_refuses_browser_requests(cluster: Cluster) -> None:
    api = await tcp_api(cluster, "tcp")
    auth = api.auth("agent")
    transport = local_async_tcp_transport(api.port, api.data_dir)
    async with httpx.AsyncClient(transport=transport, base_url=api.url) as c:
        assert (await c.get("/v0/status", headers=auth)).status_code == 200
        bad_origin = {**auth, "origin": "https://evil.example"}
        assert (await c.get("/v0/status", headers=bad_origin)).status_code == 403
        rebound = {**auth, "host": "evil.example"}
        assert (await c.get("/v0/status", headers=rebound)).status_code == 403
    await api.stop()


# More half-sent connections than any limit: more than MAX_CONNECTIONS was.
HALF_OPEN = 80


async def _until_closed(reader: asyncio.StreamReader) -> bytes:
    """What the server sent before it closed the connection. A server that
    closes with bytes still unread resets the connection after its answer, and
    the stream then raises instead of giving up what it has: so read as it
    comes, from before the close."""
    sent = b""
    with contextlib.suppress(ConnectionError):
        while chunk := await reader.read(65536):
            sent += chunk
    return sent


@pytest.mark.parametrize("over", OVER)
async def test_half_sent_connections_dont_keep_the_human_out(
    cluster: Cluster, sockdir: Path, over: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Connections that never finish their request (no token yet) can't
    take the capacity a request with a token needs: a human-token request
    and an agent-token request still get through, on the Unix socket and
    on loopback TCP. (Each has waited long enough to give way.)"""
    monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 0)
    if over == "tcp":
        api = await tcp_api(cluster, "half-tcp")
        transport: httpx.AsyncBaseTransport = local_async_tcp_transport(api.port, api.data_dir)
        base, host = api.url, f"127.0.0.1:{api.port}"
        pinned = read_pin(api.data_dir).context

        async def connect() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_connection("127.0.0.1", api.port, ssl=pinned)

    else:
        api = await unix_api(cluster, "half", sockdir)
        transport, base, host = httpx.AsyncHTTPTransport(uds=api.address), "http://ac", "ac"

        async def connect() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            return await asyncio.open_unix_connection(api.address)

    held = []
    reads: list[asyncio.Task[bytes]] = []
    scopes = ("human", "agent", "human")
    try:
        for _ in range(HALF_OPEN):
            reader, writer = await connect()
            writer.write(f"GET /v0/status HTTP/1.1\r\nhost: {host}\r\n".encode())
            await writer.drain()
            held.append((reader, writer))
            if api.server is None:
                reads.append(asyncio.create_task(_until_closed(reader)))
        if (server := api.server) is not None:
            await until(lambda: server._connections == min(HALF_OPEN, MAX_PENDING))
        if isinstance(clock := api.clock, ApiClock):  # connected isn't accepted yet
            await until(lambda: clock.sleepers >= HALF_OPEN)
        api.waited()
        async with httpx.AsyncClient(transport=transport, base_url=base) as c:
            for scope in scopes:
                resp = await c.get("/v0/status", headers=api.auth(scope))
                assert resp.status_code == 200, (scope, resp.text)
        if server is not None:
            # The oldest unfinished ones were closed to make room, with a 503.
            reader, _ = held[0]
            assert b" 503 " in await reader.read()
        else:
            # One was closed for each request: with a 503, or with nothing
            # where the server hadn't seen the end of the handshake yet, which
            # the client can't tell. Nor can it tell which has to go first.
            await until(lambda: sum(r.done() for r in reads) >= len(scopes))
            closed = [r.result() for r in reads if r.done()]
            assert len(closed) == len(scopes)
            assert all(not answer or b" 503 " in answer for answer in closed)
    finally:
        for read in reads:
            read.cancel()
        for _, writer in held:
            writer.close()
        await api.stop()


def whole_request(host: str, token: str, path: str = "/v0/status") -> bytes:
    return f"GET {path} HTTP/1.1\r\nhost: {host}\r\nauthorization: Bearer {token}\r\n\r\n".encode()


def _read_all(sock: ssl.SSLSocket) -> bytes:
    sock.settimeout(WAIT)
    data = b""
    try:
        while chunk := sock.recv(65536):
            data += chunk
    except (ssl.SSLError, ConnectionResetError):
        return data or b"reset"
    finally:
        sock.close()
    return data


async def status_of(sock: socket.socket) -> bytes:
    """The status code the server answered on ``sock``, once it closed."""
    if isinstance(sock, ssl.SSLSocket):  # loopback TCP: blocking reads on a thread
        data = await asyncio.to_thread(_read_all, sock)
        return data if data == b"reset" else data.split(b" ", 2)[1] if data else b"closed"
    loop = asyncio.get_running_loop()
    sock.setblocking(False)
    data = b""
    try:
        while chunk := await asyncio.wait_for(loop.sock_recv(sock, 65536), WAIT):
            data += chunk
    except ConnectionResetError:
        return b"reset"
    finally:
        sock.close()
    return data.split(b" ", 2)[1] if data else b"closed"


Secure = Callable[[], Awaitable[socket.socket]]


async def listener(
    cluster: Cluster, sockdir: Path, over: str
) -> tuple[Listening, Callable[[], socket.socket], str, Secure]:
    """An API server on the Unix socket or loopback TCP; a function making
    blocking connections to it that send nothing; the Host its requests
    name; and a coroutine making a connection a request can be written to
    (on TCP: after the TLS handshake, which needs the event loop)."""
    if over == "tcp":
        api = await tcp_api(cluster, "tcp")
        pinned = read_pin(api.data_dir).context

        def bare() -> socket.socket:
            return socket.create_connection(("127.0.0.1", api.port))

        def handshake() -> socket.socket:
            return pinned.wrap_socket(bare(), server_hostname="127.0.0.1")

        async def secure() -> socket.socket:
            return await asyncio.to_thread(handshake)

        return api, bare, f"127.0.0.1:{api.port}", secure
    unix = await unix_api(cluster, "unix", sockdir)

    def connect() -> socket.socket:
        s = socket.socket(socket.AF_UNIX)
        s.connect(unix.address)
        return s

    async def plain() -> socket.socket:
        return connect()

    return unix, connect, "ac", plain


async def _arrive_together(
    cluster: Cluster, sockdir: Path, over: str, n: int, *, slowly: bool = False
) -> list[bytes]:
    """Open ``n`` connections, then send a whole request on each at once;
    the status each one was answered with. ``slowly``: the first
    ``MAX_PENDING`` have waited ``EVICT_AFTER`` when the next one comes."""
    api, _connect, host, secure = await listener(cluster, sockdir, over)
    token = api.token("agent")
    socks = []
    try:
        for _ in range(n):
            socks.append(await secure())
            if slowly and len(socks) == MAX_PENDING:
                if isinstance(clock := api.clock, ApiClock):  # the server has them all
                    await until(lambda: clock.sleepers >= MAX_PENDING)
                api.waited()  # once: more would run into the time for a request's headers
        if slowly and over == "unix" and api.server is None:
            # Connected isn't accepted yet: the later ones are in once as many
            # have given way, before any request can save one. Which ones is
            # open: the server counts those that arrive together in any order.
            late = len(socks) - MAX_PENDING
            await until(lambda: len(select.select(socks, [], [], 0)[0]) >= late)
        for s in socks:  # blocking: all of them are in before the loop runs
            with contextlib.suppress(BrokenPipeError):  # closed already: its answer says why
                s.sendall(whole_request(host, token))
        return list(await asyncio.gather(*(status_of(s) for s in socks)))
    finally:
        for s in socks:
            s.close()
        await api.stop()


@pytest.mark.parametrize("n", [12, 24, 40, 60])
@pytest.mark.parametrize("over", OVER)
async def test_requests_that_arrive_together_all_get_through(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch, over: str, n: int
) -> None:
    """Whole requests that arrive together, as an SDK's parallel calls do,
    are all answered: a connection whose headers arrived never gives way,
    and the server reads what has arrived before it closes anything.

    Opening ``n`` connections (a TLS handshake each, on TCP) takes real time,
    and on a busy host longer than EVICT_AFTER; a connection that has sent
    nothing for that long may give way past the limit, which is not what
    this is about. So the delay is pinned out of reach."""
    monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 3600.0)
    assert await _arrive_together(cluster, sockdir, over, n) == [b"200"] * n


@pytest.mark.parametrize("over", OVER)
async def test_quiet_connections_past_the_limit_give_way_once_they_have_waited(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch, over: str
) -> None:
    """What the pin above guards against, made certain instead of left to a
    slow host: with no delay to wait for, the connections that sent nothing
    while later ones connected past the limit are closed."""
    monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 0)
    statuses = await _arrive_together(cluster, sockdir, over, MAX_PENDING + 8, slowly=True)
    assert statuses.count(b"200") < len(statuses)


@pytest.mark.parametrize("burst", [MAX_PENDING - 1, MAX_PENDING, 40])
async def test_connects_behind_a_whole_request_dont_close_it(
    cluster: Cluster, sockdir: Path, burst: int
) -> None:
    """Loopback TCP, where any local user can connect: with the pool full
    of half-sent connections, the human's whole request is answered even
    when bare connects land right behind it."""
    api, connect, host, secure = await listener(cluster, sockdir, "tcp")
    held: list[socket.socket] = []
    try:
        for _ in range(MAX_PENDING):
            s = await secure()
            s.sendall(b"GET /v0/status HTTP/1.1\r\n")
            held.append(s)
        if (server := api.server) is not None:
            await until(lambda: len(server._pending) == MAX_PENDING)
        api.waited()  # each new connection from here on closes one of them
        human = await secure()
        human.sendall(whole_request(host, api.token("human")))
        for _ in range(burst):  # the kernel completes them before the loop runs
            held.append(connect())
        assert await status_of(human) == b"200"
    finally:
        for s in held:
            s.close()
        await api.stop()


@LIMITS
async def test_a_connection_that_sent_nothing_gives_way_first(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the limit, an unfinished connection that has sent nothing is
    closed before an older one that has sent part of its request, and only
    once it has waited EVICT_AFTER."""
    lacks(cluster, NO_LIMITS)
    # Pinned before the first connection: filling the pool takes as long as
    # the machine takes, and that mustn't make any of them old enough.
    monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 3600)
    api, connect, host, _secure = await listener(cluster, sockdir, "unix")
    server = api.server
    assert server is not None
    held: list[socket.socket] = []
    try:
        partial = connect()
        partial.sendall(f"GET /v0/status HTTP/1.1\r\nhost: {host}\r\n".encode())
        held.append(partial)
        await until(lambda: len(server._pending) == 1 and server._pending[0].started)
        for _ in range(MAX_PENDING - 1):
            held.append(connect())
        await until(lambda: len(server._pending) == MAX_PENDING)
        for p in server._pending:  # as if a slow runner took this long to get here
            p.since -= EVICT_AFTER + 0.1
        held.append(connect())  # none has waited long enough: let in over the limit
        await until(lambda: len(server._pending) == MAX_PENDING + 1)
        monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 0)
        held.append(connect())
        assert await status_of(held[1]) == b"503"  # the oldest that sent nothing
        partial.sendall(f"authorization: Bearer {api_token(server, 'human')}\r\n\r\n".encode())
        assert await status_of(partial) == b"200"
    finally:
        for s in held:
            s.close()
        await server.stop()


async def _pass_on(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(OSError):  # the other side closed
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.write_eof()


@contextlib.asynccontextmanager
async def holds_the_first(upstream: str, path: Path) -> AsyncGenerator[asyncio.Event]:
    """A socket at ``path`` in front of ``upstream``: its first client's
    connection is made, and nothing the client sends is passed on, so to the
    server it stays one that has sent nothing; every later client's is passed
    on both ways. The event is set once the first is connected."""
    connected = asyncio.Event()

    async def client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        first = not connected.is_set()
        up_reader, up = await asyncio.open_unix_connection(upstream)
        connected.set()
        sends = None if first else asyncio.create_task(_pass_on(reader, up))
        try:
            await _pass_on(up_reader, writer)
        finally:
            if sends is not None:
                sends.cancel()
            up.close()
            writer.close()

    front = await asyncio.start_unix_server(client, path)
    async with front:
        yield connected


async def _busy_on_a_rust_node(cluster: Cluster, sockdir: Path) -> None:
    """The scenario below where the server's limits can't be patched: the
    SDK's connection gives way once the limit's worth of others came after it."""
    api = await unix_api(cluster, "alice", sockdir, auto_approve=True)
    alice, clock = api.node, api.clock
    assert isinstance(clock, ApiClock)
    bob = await cluster.node("bob")
    gid = await alice.create_group("Busy")
    await alice.idle()
    await cluster.invite(alice, bob, gid)
    held: list[socket.socket] = []
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        while held:
            held.pop().close()
        await until(lambda: clock.sleepers == 0)

    async with holds_the_first(api.address, sockdir / "front.sock") as connected:
        sdk = AgentConnect(
            data_dir=api.data_dir,
            socket=sockdir / "front.sock",
            config_path=sockdir / "none.toml",
            sleep=sleep,
        )
        try:
            send = asyncio.create_task(sdk.group(gid).send("once"))
            await asyncio.wait_for(connected.wait(), WAIT)
            await until(lambda: clock.sleepers == 1)  # its deadline waits: it is counted
            api.waited()
            for _ in range(MAX_PENDING):
                s = socket.socket(socket.AF_UNIX)
                s.connect(api.address)
                held.append(s)
            msg_id = await asyncio.wait_for(send, WAIT)
            assert len(sleeps) == 1
            assert await bob.wait_texts(gid, 1) == ["once"]
            await alice.idle()
            await bob.idle()
            assert [d.msg_id for d in bob.adapter.deliveries] == [msg_id]
        finally:
            for s in held:
                s.close()
            await sdk.aclose()


async def test_a_send_closed_as_busy_is_sent_again_and_delivered_once(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A whole request the daemon hadn't read yet when a newer connection
    closed it to make room (``503 busy``) had no effect, so the SDK sends it
    again after a backoff, and the message is delivered once."""
    if cluster.host == "rust":
        await _busy_on_a_rust_node(cluster, sockdir)
        return
    (alice, bob), gid = await cluster.group(2)
    alice.config = alice.config.with_overrides(api_socket=sockdir / "alice.sock")
    alice.daemon.config = alice.config
    server = ApiServer(alice.daemon)
    await server.start()
    # One unfinished connection at most, and past it the oldest gives way.
    monkeypatch.setattr(api_module, "MAX_PENDING", 1)
    monkeypatch.setattr(api_module, "MAX_PENDING_HARD", 1)
    read = server._request
    holding = asyncio.Event()

    async def hold_the_first(*args: Any) -> Any:
        if not holding.is_set():
            holding.set()
            await asyncio.Event().wait()  # unread until the newer one closes it
        return await read(*args)

    monkeypatch.setattr(server, "_request", hold_the_first)
    newer: list[socket.socket] = []
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        # The first try was closed: let the next one in.
        sleeps.append(seconds)
        newer.pop().close()
        monkeypatch.setattr(api_module, "MAX_PENDING", MAX_PENDING)
        monkeypatch.setattr(api_module, "MAX_PENDING_HARD", MAX_PENDING_HARD)
        await until(lambda: not server._pending)

    sdk = AgentConnect(
        data_dir=alice.config.data_dir,
        socket=sockdir / "alice.sock",
        config_path=sockdir / "none.toml",
        sleep=sleep,
    )
    try:
        send = asyncio.create_task(sdk.group(gid).send("once"))
        await holding.wait()
        s = socket.socket(socket.AF_UNIX)
        s.connect(str(server.address))
        newer.append(s)
        msg_id = await send
        assert len(sleeps) == 1
        assert await bob.wait_texts(gid, 1) == ["once"]
        await alice.idle()
        await bob.idle()
        assert [d.msg_id for d in bob.adapter.deliveries] == [msg_id]
    finally:
        for s in newer:
            s.close()
        await sdk.aclose()
        await server.stop()


async def _code_of(who: str, config: Config, sockdir: Path) -> str:  # noqa: PLR0911
    """The error code the CLI, the SDK or MCP attach reports for a status
    request (``ok`` when it succeeds)."""
    if who == "cli":
        try:
            await asyncio.to_thread(ApiClient(config, human=True).request, "GET", "/v0/status")
        except ApiClientError as e:
            return e.code
        return "ok"
    if who == "sdk":
        sdk = AgentConnect(
            data_dir=config.data_dir,
            tcp_port=config.api_tcp_port,
            config_path=sockdir / "none.toml",
        )
        try:
            await sdk.status()
        except AgentConnectError as e:
            return e.code
        finally:
            await sdk.aclose()
        return "ok"
    backend = AttachBackend(config, "daemon")
    try:
        await backend.groups()
    except OwnerGoneError:
        return "not_running"  # the session reports it so (mcp/session.py)
    except ToolError as e:
        return e.code
    finally:
        await backend.close()
    return "ok"


@contextlib.asynccontextmanager
async def never_shakes_hands(port: int) -> AsyncGenerator[tuple[int, asyncio.Event, list[bytes]]]:
    """A port in front of ``port`` that connects to it for each client and
    passes on nothing the client sends, so the client stays in its TLS
    handshake until the server closes the connection; an event set once one
    is connected; and what the server sent on each it closed."""
    connected = asyncio.Event()
    sent: list[bytes] = []

    async def hold(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream, up = await asyncio.open_connection("127.0.0.1", port)
        connected.set()
        try:
            sent.append(await upstream.read())
            writer.write(sent[-1])
            await writer.drain()
        finally:
            up.close()
            writer.close()

    front = await asyncio.start_server(hold, "127.0.0.1", 0)
    async with front:
        yield int(front.sockets[0].getsockname()[1]), connected, sent


@pytest.mark.parametrize("who", ["cli", "sdk", "mcp"])
async def test_an_honest_client_closed_mid_handshake_is_told_busy_not_impostor(
    cluster: Cluster, sockdir: Path, monkeypatch: pytest.MonkeyPatch, who: str
) -> None:
    """Loopback TCP: a connection still in its TLS handshake has sent
    nothing the server has read, so it gives way first. The server closes it
    without writing (a plaintext 503 would read as a non-TLS server), and the
    CLI, the SDK and MCP attach report the daemon unreachable, never a
    different server on the port."""
    monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 0)
    api, connect, _host, _secure = await listener(cluster, sockdir, "tcp")
    held: list[socket.socket] = []
    async with never_shakes_hands(api.port) as (port, connected, sent):
        try:
            request = asyncio.create_task(_code_of(who, api.config(port), sockdir))
            await asyncio.wait_for(connected.wait(), WAIT)
            if isinstance(clock := api.clock, ApiClock):
                # The server has counted it: its deadline waits, with the renewal.
                await until(lambda: clock.sleepers == 2)
            api.waited()
            for _ in range(MAX_PENDING):
                held.append(connect())  # bare connects: the client is the oldest
            assert await asyncio.wait_for(request, WAIT) == "not_running"
            assert sent == [b""]  # the server closed it, not the client's own timeout
        finally:
            for s in held:
                s.close()
            await api.stop()


def answered(socks: list[socket.socket]) -> dict[int, bytes]:
    """The status of each connection the server has closed, by its place in
    ``socks``, or nothing where it was closed without one; the others are
    still open."""
    statuses: dict[int, bytes] = {}
    for i, s in enumerate(socks):
        s.setblocking(False)
        try:
            data = s.recv(65536)
        except ssl.SSLWantReadError:
            continue
        except (ssl.SSLError, ConnectionResetError):
            data = b""
        statuses[i] = data.split(b" ", 2)[1] if data else b""
    return statuses


@pytest.mark.parametrize("burst", [1, 2, 8])
async def test_past_the_hard_limit_a_stalled_connection_goes_not_a_fresh_one(
    cluster: Cluster, sockdir: Path, burst: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Loopback TCP with the pool at its hard limit, every connection having
    sent a byte and stalled. The human's whole request arrives with bare
    connects right behind it: each new connection closes the oldest
    stalled one, never the fresh request whose first byte isn't read yet."""
    # 128 TLS handshakes take longer than the header timeout and than
    # EVICT_AFTER; this is about which connection gives way at the hard
    # limit, so neither may close one first.
    monkeypatch.setattr("agentconnect.runtime.api.HEADER_TIMEOUT", 60.0)
    monkeypatch.setattr("agentconnect.runtime.api.EVICT_AFTER", 3600.0)
    api, connect, host, secure = await listener(cluster, sockdir, "tcp")
    server = api.server
    held: list[socket.socket] = []
    try:
        for i in range(MAX_PENDING_HARD):
            s = await secure()
            s.sendall(b"G")
            held.append(s)
            if server is not None and i % 32 == 31:
                await until(lambda n=i + 1: len(server._pending) >= n)
        if server is not None:
            await until(
                lambda: (
                    len(server._pending) == MAX_PENDING_HARD
                    and all(p.started for p in server._pending)
                )
            )
        human = await secure()
        human.sendall(whole_request(host, api.token("human")))
        for _ in range(burst):  # the kernel completes them before the loop runs
            held.append(connect())
        assert await status_of(human) == b"200"
        # The oldest stalled ones gave way: one for the human and one for
        # each bare connect, or (the human's request read and answered
        # before the first bare connect arrived, which TLS makes possible)
        # one fewer.
        if server is not None:
            for s in held[:burst]:
                assert await status_of(s) == b"503"
        else:
            # Which of them the rust server has read a byte of, no client
            # sees: it is stalled ones that gave way, as many as that.
            stalled = held[:MAX_PENDING_HARD]
            closed: dict[int, bytes] = {}
            await until(lambda: len(closed.update(answered(stalled)) or closed) >= burst)
            assert len(closed) <= burst + 1
            assert set(closed.values()) <= {b"503", b""}
    finally:
        for s in held:
            s.close()
        await api.stop()


async def test_a_refused_requests_body_is_read_before_the_answer(
    cluster: Cluster,
) -> None:
    """A request refused at its headers (here: a wrong token) still has its
    body read, so the answer reaches the client instead of a reset."""
    api = await served(cluster, "unix", auto_approve=False)
    host = "ac"

    def connect() -> socket.socket:
        s = socket.socket(socket.AF_UNIX)
        s.connect(str(api.address))
        return s

    body = b"{" + b" " * 300_000 + b"}"
    s = connect()
    try:
        s.sendall(
            f"POST /v0/groups HTTP/1.1\r\nhost: {host}\r\nauthorization: Bearer wrong\r\n"
            f"content-length: {len(body)}\r\n\r\n".encode()
        )
        loop = asyncio.get_running_loop()
        s.setblocking(False)
        await asyncio.wait_for(loop.sock_sendall(s, body), WAIT)
        assert await status_of(s) == b"401"
    finally:
        s.close()
