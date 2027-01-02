"""The ``rust`` host's node: the Rust runtime through core-py's
``agentconnect_core.Node``, driven only through its public surfaces
(harness/CONTRACT.md).

It opens with the config tables a Python host's config gives, the cluster's
seed and a clock that starts at the cluster's and moves when the cluster's
:meth:`~agentconnect_harness.cluster.Cluster.advance` moves it. Its local API
is served on its socket (``Node.serve``), and a scenario calls it with the
human or agent token, as a client does. The node has no change pulse, so a
wait polls (TESTING.md), and also wakes on a frame through any node's relay
proxy."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import socket
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, override

import agentconnect_core as ac
from agentconnect._node_adapter import NodeAdapter
from agentconnect.adapter import (
    Adapter,
    Delivery,
    Event,
    RecordingAdapter,
)
from agentconnect.api_tls import read_pin
from agentconnect.clock import FakeClock, SystemClock
from agentconnect.sockets import bind_path
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE
from agentconnect_harness.proxy import RelayProxy
from agentconnect_harness.waits import SignIn, limited, read_again

#: How often a wait reads the node again: it has no pulse to wait on. Each
#: read is a request to the node, and a wait also wakes on a frame through a
#: relay proxy or a recorded delivery: often enough to keep a scenario
#: moving, seldom enough not to load the machine with requests.
POLL = 0.02

#: How long one take from the delivery queue waits before the recorder
#: takes again: short, so nothing of a test's node waits long after it.
TAKE_WAIT = 0.5

#: Where a node's local API listens on TCP.
LOOPBACK = "127.0.0.1"

OK = 200
NOT_FOUND = 404

#: The message kind of each webhook ``event`` the queue's payload names
#: (``agentconnect.payloads.MESSAGE_EVENTS``, reversed); any other event is
#: the kind itself.
KIND_OF_EVENT = {
    "message": "a2a.message",
    "task_status": "a2a.task_status",
    "task_artifact": "a2a.task_artifact",
    "task_cancel": "a2a.task_cancel",
    "agent_card": "a2a.agent_card",
}


def _wait() -> float:
    from agentconnect_harness.cluster import WAIT  # noqa: PLC0415 (a cycle)

    return WAIT


def _http_request(
    method: str, path: str, body: Any, token: str | None, host: str = "localhost"
) -> bytes:
    """One request as a client writes it, the connection closed after."""
    payload = b"" if body is None else json.dumps(body).encode()
    head = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        "Connection: close",
        f"Content-Length: {len(payload)}",
    ]
    if token is not None:
        head.append(f"Authorization: Bearer {token}")
    if body is not None:
        head.append("Content-Type: application/json")
    return ("\r\n".join(head) + "\r\n\r\n").encode() + payload


def _http_answer(raw: bytes) -> tuple[int, dict[str, Any]]:
    """The status and JSON of an answer read to its end."""
    status_line, _, rest = raw.partition(b"\r\n")
    _, _, answer = rest.partition(b"\r\n\r\n")
    return int(status_line.split()[1]), json.loads(answer)


def _connect(at: Path, tcp_port: int, data_dir: Path) -> socket.socket:
    """A blocking connection to a local API: on loopback TCP, with the
    certificate pinned in ``data_dir``, or on its socket at ``at``."""
    if tcp_port:
        raw = socket.create_connection((LOOPBACK, tcp_port), timeout=_wait())
        return read_pin(data_dir).context.wrap_socket(raw, server_hostname=LOOPBACK)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(_wait())
    s.connect(str(at))
    return s


async def socket_request(
    path_to: Path, method: str, path: str, body: Any = None, *, token: str | None
) -> tuple[int, dict[str, Any]]:
    """One request over a local API's Unix socket at ``path_to``, as a
    client sends it: the answer's status and JSON. Either runtime's node
    serves it, a long path at the short one that stands for it."""
    streams = await asyncio.open_unix_connection(str(bind_path(path_to)))
    return await _exchange(streams, _http_request(method, path, body, token))


async def _exchange(
    streams: tuple[asyncio.StreamReader, asyncio.StreamWriter], request: bytes
) -> tuple[int, dict[str, Any]]:
    """Send ``request`` on a new connection: the answer's status and JSON."""
    reader, writer = streams
    try:
        writer.write(request)
        await writer.drain()
        raw = await reader.read()
    finally:
        writer.close()
    return _http_answer(raw)


def delivery_of(payload: dict[str, Any]) -> Delivery:
    """The :class:`Delivery` a recording adapter would have got for one the
    node queued, from its payload (the webhook's shape). The payload keeps
    only the reply references and addressees of the inner message, so
    ``inner`` holds just those."""
    inner = {k: payload[k] for k in ("reply_to", "addressee") if k in payload}
    return Delivery.from_json(
        {
            **payload,
            "group_id": payload["group"]["id"],
            "kind": KIND_OF_EVENT.get(payload["event"], payload["event"]),
            "body": payload["a2a"],
            "inner": inner,
        }
    )


class RustRecording(RecordingAdapter):
    """A recording adapter for the Rust node: ``deliveries`` from its
    delivery queue (:meth:`RustNode._record`), and ``events`` read from its
    events route as the agent reads them, each time they are looked at: the
    node has no adapter hook to hand them over."""

    def __init__(self, read: Callable[[int], list[dict[str, Any]]]) -> None:
        self._read = read
        self._events: list[Event] = []
        self._after = 0
        super().__init__()

    @property
    @override
    def events(self) -> list[Event]:
        for row in self._read(self._after):
            self._after = int(row["seq"])
            self._events.append(
                Event(row["type"], row["group_id"], dict(row["data"]), row["event_id"])
            )
        return self._events

    @events.setter
    @override
    def events(self, value: list[Event]) -> None:
        self._events = value

    @override
    async def wait_for(self, predicate: Callable[[], bool], within: float = 5.0) -> None:
        """Wait until ``predicate`` holds: read again on a recorded delivery
        and every :data:`POLL` seconds, as a new event on the node pokes
        nothing here (TESTING.md: polled, under a limit)."""

        async def loop() -> None:
            while True:
                self._changed.clear()  # before checking: no poke is lost
                if predicate():
                    return
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._changed.wait(), POLL)

        await limited(loop(), within)


class ApiCallError(Exception):
    """A local-API call answered with an error: its status and body."""

    def __init__(self, status: int, body: dict[str, Any]) -> None:
        super().__init__(f"{status} {body.get('code')}: {body.get('message')}")
        self.status = status
        self.body = body
        #: The refusal's code, as the API answers it.
        self.code = str(body.get("code"))


class ApiClock:
    """The clock of a rust node's API server, when a scenario drives it
    (``api_clock``): its connections' deadlines and its certificate's dates
    follow it, and the node's own clock doesn't. It answers after the node
    stopped too."""

    def __init__(self, native: ac.Node) -> None:
        self._native = native

    @property
    def sleepers(self) -> int:
        """The renewal of the certificate, and each open connection's deadline."""
        return self._native._api_sleepers_for_testing()

    def advance(self, by: timedelta | float) -> None:
        seconds = by.total_seconds() if isinstance(by, timedelta) else by
        self._native._advance_api_for_testing(seconds)


def _crashed(e: RuntimeError) -> bool:
    """Whether the queue failed as a simulated crash ended the node's store:
    it hands out and takes nothing more, until the test stops the node."""
    return str(e).endswith("storage: stopped")


@dataclass
class RustNode:
    """A node on the Rust runtime, in a cluster."""

    name: str
    tables: dict[str, Any]
    data_dir: Path
    proxy: RelayProxy
    clock: FakeClock
    seed: int
    #: The relay's REST URL: the proxy passes on the WebSocket only.
    rest_url: str | None = None
    host: str = "rust"
    starts: int = 0
    peers: list[Any] = field(default_factory=list, repr=False, compare=False)
    native: ac.Node | None = None
    #: What the node handed over, as a Python host's recording adapter
    #: records it: its delivery queue's messages and its events; with
    #: ``python_adapter``, what the recording adapter registered on the node
    #: was handed.
    adapter: RecordingAdapter = field(init=False, repr=False)
    #: Register a recording adapter itself on the node, as a Python adapter
    #: (``recording``, when given one), in place of its delivery queue.
    python_adapter: bool = False
    recording: RecordingAdapter | None = field(default=None, repr=False)
    #: Builds the Python adapters registered after the recording one, fresh
    #: at each start; :attr:`extra` holds the running ones by name.
    make_extra: Callable[[], list[Adapter]] | None = field(default=None, repr=False)
    extra: dict[str, Adapter] = field(default_factory=dict, repr=False)
    #: Leave the delivery queue to the MCP sessions attached to the node,
    #: which find it by its data directory: the API socket is the one there.
    for_sessions: bool = False
    _recording: asyncio.Task[None] | None = field(default=None, repr=False)
    # A short directory for the API socket: pytest's paths can be too long.
    _sockdir: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="ac-")))
    #: Serve the local API on this loopback TCP port, in place of the socket.
    api_tcp_port: int = 0
    #: Give the API server a clock the scenario drives (:class:`ApiClock`),
    #: starting now: clients check the certificate's dates on the system's.
    drive_api_clock: bool = False
    api_clock: ApiClock | None = field(default=None, repr=False)
    #: How far its clock is ahead of the cluster's (:meth:`advance_alone`).
    ahead: float = 0
    #: Run in the separate-OS-user mode, with the open's checks as they are:
    #: agents under a UID that isn't this process's, in its own group, and a
    #: config file the host vouches is root's, as standing rules need.
    separate_user: bool = False
    #: Have it ask a group it fell behind in for a way back, as no release
    #: does yet (ADR-014). It joins no group before that.
    asks_for_a_way_back: bool = False

    def __post_init__(self) -> None:
        if self.python_adapter:
            self.adapter = self.recording if self.recording is not None else RecordingAdapter()
        else:
            self.adapter = RustRecording(self._events_after)

    def _events_after(self, after: int) -> list[dict[str, Any]]:
        """The events past ``after``, every page of them, as the agent reads
        them; none while the node is stopped."""
        rows: list[dict[str, Any]] = []
        while self._running():
            page = self.api_now("GET", f"/v0/events?after={after}", scope="agent")
            batch = [] if page is None else list(page["events"])
            if not batch:
                break
            rows += batch
            after = int(batch[-1]["seq"])
        return rows

    @property
    def socket(self) -> Path:
        if self.for_sessions:
            return self.data_dir / "agentconnectd.sock"
        return self._api_dir / "api.sock"

    @property
    def _api_dir(self) -> Path:
        """The agents' directory in the separate-OS-user mode: the node makes
        it, with the mode it asks for."""
        return self._sockdir / "agent" if self.separate_user else self._sockdir

    async def start(self, *, offline: bool = False) -> None:
        self._sockdir.mkdir(mode=0o700, exist_ok=True)  # a stop removes it
        api = {"tcp_port": self.api_tcp_port} if self.api_tcp_port else {"socket": str(self.socket)}
        tables = {**self.tables, "api": api}
        if self.separate_user:
            tables["isolation"] = {
                "enabled": True,
                "agent_dir": str(self._api_dir),
                "group": str(os.getgid()),
                "agent_users": [str(os.geteuid() + 1)],
            }
        self.native = ac.Node._open_for_testing(
            json.dumps(tables),
            config_path=self.data_dir / "config.toml",
            root_owned=self.separate_user,
            environ={},
            # A fresh seed per start, as the Python host's: a restarted node
            # must not draw its first run's ids and nonces again.
            seed=self.seed + self.starts,
            now_secs=self.clock.now().timestamp() + self.ahead,
            relay_rest_url=self.rest_url,
        )
        if self.asks_for_a_way_back:
            self.native._enable_resync_for_testing()
        if self.drive_api_clock:
            self.native._set_api_clock_for_testing(SystemClock().now().timestamp())
            self.api_clock = ApiClock(self.native)

        if self.python_adapter:
            extra = [] if self.make_extra is None else self.make_extra()
            self.extra = {a.name: a for a in extra}
            await self.native.start_with_adapters([NodeAdapter(a) for a in (self.adapter, *extra)])
            self.native.serve()
        else:
            self.native.start(deliveries=True)
            self.native.serve()
            if not self.for_sessions:
                self._recording = asyncio.ensure_future(self._record(self.native.delivery_queue()))
        self.starts += 1
        if not offline:
            await self.connected()

    async def restart(self) -> None:
        """Stop, and start again on the same data directory and keys."""
        await self.stop()
        await limited(self.proxy.wait_no_sessions(), _wait())
        await self.start()

    async def stop(self) -> None:
        """Stop without any flush, as the Python hosts' nodes do."""
        try:
            if self.native is not None:
                native, self.native = self.native, None
                await native.stop(flush=0)
        finally:
            if self._recording is not None:
                # The recorder awaits only its take, and a cancelled take
                # leases nothing: so cancelling it never drops a message it
                # recorded but hadn't acked. Collected whether the node's
                # stop raised or not, so nothing of it outlives the test.
                recording, self._recording = self._recording, None
                recording.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await recording
            shutil.rmtree(self._sockdir, ignore_errors=True)

    def _running(self) -> bool:
        return self.native is not None

    async def _record(self, queue: ac.DeliveryQueue) -> None:
        """Take what the node queues for its agent, record it and ack it,
        as an attached MCP session would, until the node stops."""
        while self._running():
            try:
                batch = await queue.take(wait_secs=TAKE_WAIT)
            except RuntimeError as e:
                if not _crashed(e):
                    raise
                return
            try:
                lease, items, _more = batch.claim()
            except RuntimeError as e:
                if not str(e).endswith("no longer held"):
                    raise
                continue  # its lease ran out, or the node stopped meanwhile
            if not lease:
                continue  # the wait ran out, or the queue closed
            for _, payload in items:
                self.adapter.deliveries.append(delivery_of(json.loads(payload)))
            try:
                queue.ack(lease, [i for i, _ in items])
            except RuntimeError as e:
                # The node stopped since the take: what it handed over stays
                # recorded, and it keeps the unacked rows. Any other refusal
                # fails the test.
                stopped = not self._running() and str(e).endswith("the node is stopped")
                if not (stopped or _crashed(e)):
                    raise
            self.adapter._poke()

    async def wait_texts(self, group_id: str, n: int) -> list[str]:
        """The texts recorded in ``group_id``, once there are ``n``."""
        await self.adapter.wait_for(lambda: len(self.adapter.texts(group_id)) >= n, _wait())
        return self.adapter.texts(group_id)

    def advance(self, seconds: float) -> None:
        """Move the node's clock, as the cluster moves its own."""
        if self.native is not None:
            self.native._advance_for_testing(seconds)

    def advance_between_hand_overs(self, seconds: float) -> bool:
        """The same if the node hands nothing to an adapter now, and whether its
        clock is where it should be: a stopped node has none to move."""
        if self.native is None:
            return True
        return self.native._advance_between_hand_overs_for_testing(seconds)

    def advance_alone(self, seconds: float) -> None:
        """Move this node's clock and nobody else's, for good. A day that
        passes for one member makes its next message begin with a key update.
        If it passed for all, the owner and the admins would renew their keys
        as well (SPEC 3.1), up to an hour later or at once."""
        self.ahead += seconds
        self.advance(seconds)

    def token(self, scope: str = "human") -> str:
        name = HUMAN_TOKEN_FILE if scope == "human" else API_TOKEN_FILE
        return (self.data_dir / name).read_text().strip()

    async def api(
        self, method: str, path: str, body: Any = None, *, scope: str = "human"
    ) -> dict[str, Any]:
        """Call the node's local API with the scope's token; an error
        answer raises :class:`ApiCallError`."""
        status, answer = await self.request(method, path, body, token=self.token(scope))
        if status != OK:
            raise ApiCallError(status, answer)
        return answer

    async def request(
        self, method: str, path: str, body: Any = None, *, token: str | None
    ) -> tuple[int, dict[str, Any]]:
        """One request over the node's socket, or its TCP port, as a client
        sends it: the answer's status and JSON."""
        if not self.api_tcp_port:
            return await socket_request(self.socket, method, path, body, token=token)
        streams = await asyncio.open_connection(
            LOOPBACK, self.api_tcp_port, ssl=read_pin(self.data_dir).context
        )
        return await _exchange(streams, _http_request(method, path, body, token, self._api_host))

    @property
    def _api_host(self) -> str:
        """The ``Host`` its requests name: the TCP listener checks it."""
        return f"{LOOPBACK}:{self.api_tcp_port}" if self.api_tcp_port else "localhost"

    def api_now(self, method: str, path: str, *, scope: str = "human") -> dict[str, Any] | None:
        """A read of the local API that blocks until it answers, for a
        :meth:`wait`'s predicate: the node serves it on its own threads.
        A 404 answers ``None``; any other error raises :class:`ApiCallError`."""
        status, answer = read_again(lambda: self._read_now(method, path, scope))
        if status == NOT_FOUND:
            return None
        if status != OK:
            raise ApiCallError(status, answer)
        return answer

    def _read_now(self, method: str, path: str, scope: str) -> tuple[int, dict[str, Any]]:
        with _connect(self.socket, self.api_tcp_port, self.data_dir) as s:
            s.sendall(_http_request(method, path, None, self.token(scope), self._api_host))
            chunks = []
            while chunk := s.recv(65536):
                chunks.append(chunk)
        if not chunks:
            msg = f"{method} {path}: closed without an answer"
            raise ConnectionResetError(msg)
        return _http_answer(b"".join(chunks))

    async def status(self) -> dict[str, Any]:
        return await self.api("GET", "/v0/status")

    # The part of a Python host's node the wired scenarios and the
    # cluster's helpers use, over the local API.

    def approvals(self) -> list[dict[str, Any]]:
        """The join requests and knocks that wait for this node's human."""
        return list((self.api_now("GET", "/v0/approvals") or {})["approvals"])

    async def approve(self, request_id: str) -> dict[str, Any]:
        """The human approves a request; a refusal raises :class:`ApiCallError`."""
        return await self.api("POST", f"/v0/approvals/{request_id}/approve", {})

    async def reject(self, request_id: str) -> dict[str, Any]:
        """The human rejects a request; a refusal raises :class:`ApiCallError`."""
        return await self.api("POST", f"/v0/approvals/{request_id}/reject")

    async def set_adapters(self, group_id: str, names: list[str]) -> None:
        """The human chooses the adapters the group delivers to; a refusal
        raises :class:`ApiCallError`."""
        await self.api("PUT", f"/v0/groups/{group_id}/adapters", {"adapters": names})

    def held_messages(self) -> list[dict[str, Any]]:
        """The messages held for this node's human, metadata only."""
        return list((self.api_now("GET", "/v0/approvals") or {})["messages"])

    async def approve_message(self, hold_id: str) -> None:
        """The human approves a held message; a refusal raises
        :class:`ApiCallError`."""
        await self.api("POST", f"/v0/approvals/messages/{hold_id}/approve", {})

    async def reject_message(self, hold_id: str) -> None:
        """The human rejects a held message; a refusal raises
        :class:`ApiCallError`."""
        await self.api("POST", f"/v0/approvals/messages/{hold_id}/reject", {})

    async def create_group(
        self, name: str, purpose: str = "", policy: dict[str, Any] | None = None
    ) -> str:
        body: dict[str, Any] = {"name": name, "purpose": purpose}
        if policy is not None:
            body["policy"] = policy
        answer = await self.api("POST", "/v0/groups", body)
        return str(answer["group_id"])

    async def create_invite(self, group_id: str, **body: Any) -> dict[str, Any]:
        return await self.api("POST", f"/v0/groups/{group_id}/invites", body)

    async def accept_invite(
        self, url: str, display_name: str | None = None, *, rejoin: str | None = None
    ) -> dict[str, Any]:
        """The human accepts an invite; ``rejoin`` names the group it may
        bring this instance back into."""
        body: dict[str, Any] = {"url": url}
        if rejoin is not None:
            body["rejoin"] = rejoin
        if display_name is not None:
            body["display_name"] = display_name
        return await self.api("POST", "/v0/invites/accept", body)

    async def send(self, group_id: str, body: dict[str, Any], to: list[str] | None = None) -> str:
        """Send ``body`` to the group as the agent; its ``msg_id``."""
        request: dict[str, Any] = {"body": body}
        if to is not None:
            request["to"] = to
        answer = await self.api("POST", f"/v0/groups/{group_id}/messages", request, scope="agent")
        return str(answer["msg_id"])

    async def post(self, group_id: str, *, scope: str = "agent", **fields: Any) -> str:
        """Send a message as the agent or the human, with the fields the
        route takes (``text`` or ``body``, ``to``, ``kind``, ``reply_to``,
        ``addressee``, ``instance``); its ``msg_id``. A refusal raises
        :class:`ApiCallError`."""
        path = f"/v0/groups/{group_id}/messages"
        return str((await self.api("POST", path, fields, scope=scope))["msg_id"])

    async def grant_floor(
        self, group_id: str, holder: str | None, *, scope: str = "agent"
    ) -> dict[str, Any]:
        """Grant the floor, or release it, as the agent or the human; a
        refusal raises :class:`ApiCallError`."""
        path = f"/v0/groups/{group_id}/floor"
        return await self.api("POST", path, {"holder": holder}, scope=scope)

    def group_info(self, group_id: str) -> dict[str, Any] | None:
        """The group as this node holds it, or ``None``."""
        return self.api_now("GET", f"/v0/groups/{group_id}")

    async def change_policy(self, group_id: str, fields: dict[str, Any]) -> str:
        """The human's policy change: the commit's status."""
        answer = await self.api("POST", f"/v0/groups/{group_id}/policy", fields)
        return str(answer["status"])

    async def set_role(self, group_id: str, identity: str, role: str) -> str:
        """The human's role change for a member: the commit's status."""
        answer = await self.api(
            "POST", f"/v0/groups/{group_id}/members/{identity}/role", {"role": role}
        )
        return str(answer["status"])

    async def transfer_ownership(
        self, group_id: str, identity: str, *, keep_admin: bool = True
    ) -> str:
        """The owner's human hands the group to ``identity``: the commit's status."""
        body = {"identity": identity, "keep_admin": keep_admin}
        answer = await self.api("POST", f"/v0/groups/{group_id}/owner", body)
        return str(answer["status"])

    def human_events(self, group_id: str, kind: str) -> list[dict[str, Any]]:
        """The data of the human's events of ``kind`` in the group, as
        ``GET /v0/events?group=`` reads them with the human token: a read
        by group never marks them read, so retention is left as it was. A
        group with no events reads as an empty list, whether or not the node
        still holds it, as the Python runtime's store reads it; a 404 raises,
        as :meth:`succession` does, so a check that an event is absent never
        passes on an answer that wasn't the events."""
        return [dict(e["data"]) for e in self.event_rows(group_id) if e["type"] == kind]

    def event_rows(self, group_id: str) -> list[dict[str, Any]]:
        """All the group's events for the human, in order."""
        return self._event_rows(group_id, "human")

    def _event_rows(self, group_id: str, scope: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        after = 0
        while True:
            page = self.api_now("GET", f"/v0/events?group={group_id}&after={after}", scope=scope)
            if page is None:
                msg = f"no such group: {group_id}"
                raise LookupError(msg)
            batch = list(page["events"])
            if not batch:
                break
            rows += batch
            after = int(batch[-1]["seq"])
        return rows

    def succession(self, group_id: str) -> dict[str, Any]:
        """The group's owner succession as the human reads it."""
        answer = self.api_now("GET", f"/v0/groups/{group_id}/succession")
        if answer is None:
            msg = f"no such active group: {group_id}"
            raise LookupError(msg)
        return answer

    async def succession_vote(
        self, group_id: str, new_owner: str, old_owner: str | None = None
    ) -> dict[str, Any]:
        """The human's vote to replace the owner with ``new_owner``."""
        body: dict[str, Any] = {"new_owner": new_owner}
        if old_owner is not None:
            body["old_owner"] = old_owner
        return await self.api("POST", f"/v0/groups/{group_id}/succession/vote", body)

    async def succession_withdraw(self, group_id: str) -> str:
        """The human's withdrawal of its votes: the commit's status."""
        answer = await self.api("POST", f"/v0/groups/{group_id}/succession/withdraw")
        return str(answer["status"])

    async def succession_present(self, group_id: str) -> str:
        """The owner's present commit: its status."""
        answer = await self.api("POST", f"/v0/groups/{group_id}/succession/present")
        return str(answer["status"])

    def state(self, group_id: str) -> str:
        """A fingerprint of this node's view of the group (its epoch
        authenticator, through the test-hooks build's hook): equal on two
        nodes that share a view, as the Python node's :meth:`state` is.
        Never a short code."""
        if self.native is None:
            msg = "the node is stopped"
            raise RuntimeError(msg)
        fingerprint = self.native._state_fingerprint_for_testing(group_id)
        if fingerprint is None:
            msg = f"the core holds no group {group_id}"
            raise LookupError(msg)
        return bytes(fingerprint).hex()

    def inbox_state(self, sender: str, msg_id: str) -> str | None:
        """The state of the inbox row under ``(sender, msg_id)``, or ``None``
        (a read through the test-hooks build's hook)."""
        if self.native is None:
            msg = "the node is stopped"
            raise RuntimeError(msg)
        return self.native._inbox_state_for_testing(sender, msg_id)

    def queue_inner(self, group_id: str, kind: str, body: dict[str, Any], **fields: Any) -> str:
        """Queue an inner message past the sender's own checks, with
        ``fields`` replacing the inner message's own: a peer that doesn't
        enforce them (through the test-hooks build's hook). Its ``msg_id``."""
        if self.native is None:
            msg = "the node is stopped"
            raise RuntimeError(msg)
        inner = json.dumps({"kind": kind, "body": body, **fields})
        return self.native._queue_inner_for_testing(group_id, inner)

    async def introduce(
        self, group_id: str, identity: str, *, scope: str = "human"
    ) -> dict[str, Any]:
        """Introduce ``identity`` to the other member of this group of two,
        as the human or the agent; a refusal raises :class:`ApiCallError`."""
        return await self.api(
            "POST", f"/v0/groups/{group_id}/introductions", {"identity": identity}, scope=scope
        )

    async def leave(self, group_id: str, *, scope: str = "human") -> dict[str, Any]:
        """Leave the group as the human or the agent; a refusal raises
        :class:`ApiCallError`."""
        return await self.api("POST", f"/v0/groups/{group_id}/leave", {}, scope=scope)

    async def remove_member(self, group_id: str, identity: str) -> dict[str, Any]:
        """The human removes another member; a refusal raises
        :class:`ApiCallError`."""
        return await self.api("POST", f"/v0/groups/{group_id}/members/{identity}/remove", {})

    # SAS is the human's (SPEC 11): every one of these calls goes through the
    # human's routes with the human token, as a person would.

    async def set_safety(
        self, group_id: str, changes: dict[str, Any], sender: str | None = None
    ) -> None:
        """The human changes the group's safety policy, for ``sender`` only
        when one is given; a refusal raises :class:`ApiCallError`."""
        body: dict[str, Any] = {"set": changes}
        if sender is not None:
            body["sender"] = sender
        await self.api("POST", f"/v0/groups/{group_id}/safety", body)

    async def remove_instances(
        self, group_id: str, identity: str, instances: list[str]
    ) -> dict[str, Any]:
        """The human removes these instances of a member, one's own replicas
        included; a refusal raises :class:`ApiCallError`."""
        path = f"/v0/groups/{group_id}/members/{identity}/remove"
        return await self.api("POST", path, {"instances": instances})

    async def sas_start(self, group_id: str, identity: str) -> dict[str, Any]:
        """The human starts a SAS run with ``identity``."""
        return await self.api("POST", f"/v0/groups/{group_id}/members/{identity}/sas", {})

    def sas_run(self, group_id: str, run: str) -> dict[str, Any]:
        """The human's view of a SAS run (a read a wait's predicate may make)."""
        view = self.api_now("GET", f"/v0/groups/{group_id}/sas/runs/{run}")
        if view is None:
            msg = f"no SAS run {run}"
            raise KeyError(msg)
        return view

    async def mark_verified(self, group_id: str, identity: str, run: str) -> dict[str, Any]:
        """The human answers "same" for the run it compared."""
        return await self.api(
            "POST", f"/v0/groups/{group_id}/members/{identity}/verify", {"run": run}
        )

    async def sas_mismatch(self, group_id: str, run: str | None = None) -> dict[str, Any]:
        """The human says the codes differ."""
        body = {} if run is None else {"run": run}
        return await self.api("POST", f"/v0/groups/{group_id}/sas/mismatch", body)

    def audit(self) -> list[dict[str, Any]]:
        """The audit log's rows, as the human reads them."""
        answer = self.api_now("GET", "/v0/audit") or {}
        return list(answer.get("audit", []))

    @property
    def mailbox(self) -> str:
        """This instance's mailbox id, as the daemon's status gives it."""
        return str(self._status_now()["mailbox_id"])

    @property
    def instance_id(self) -> str:
        """This instance's id, as the daemon's status gives it."""
        return str(self._status_now()["instance_id"])

    @property
    def device_key(self) -> str:
        """The public key a replica invite for this node is pinned to."""
        return str(self._status_now()["device_key"])

    def _status_now(self) -> dict[str, Any]:
        status = self.api_now("GET", "/v0/status")
        if status is None:
            msg = "the node answered no status"
            raise RuntimeError(msg)
        return status

    def epoch(self, group_id: str) -> int:
        info = self.group_info(group_id)
        if info is None:
            msg = f"no group {group_id}"
            raise KeyError(msg)
        return int(info["epoch"])

    def has_group(self, group_id: str) -> bool:
        return self.group_info(group_id) is not None

    def settled_at(self, group_id: str, epoch: int) -> bool:
        """At ``epoch`` or past it in the group, or no longer active in it."""
        info = self.group_info(group_id)
        if info is None:
            return False
        return int(info["epoch"]) >= epoch or str(info["status"]) != "active"

    @property
    def link_connected(self) -> bool:
        """Whether the relay link is up, as the node's status says it."""
        return bool((self.api_now("GET", "/v0/status") or {})["relay"]["connected"])

    @property
    def outbox_queued(self) -> int:
        """How many outbox rows wait to go, as the node's status counts them."""
        return int((self.api_now("GET", "/v0/status") or {})["outbox_queued"])

    async def idle(self) -> None:
        """Wait until the outbox has nothing queued."""
        await self.wait(lambda: self.outbox_queued == 0)

    async def connected(self) -> None:
        from agentconnect_harness.cluster import WAIT  # noqa: PLC0415 (a cycle)

        async def linked() -> bool:
            try:
                return bool((await self.status())["relay"]["connected"])
            except ConnectionResetError:
                # The node closes a connection whose request doesn't come
                # within 2 s: this process stalled between the two, as on a
                # loaded machine. Asked again, as it only reads.
                return False

        signing_in = SignIn()

        async def up() -> None:
            # No pulse on the node: polled (TESTING.md).
            while not await linked():
                signing_in.help(False, self.native, self.advance_alone)
                await asyncio.sleep(POLL)

        await limited(up(), WAIT)

    @property
    def me(self) -> str:
        if self.native is None:
            msg = "the node is stopped"
            raise RuntimeError(msg)
        return self.native.me

    async def wait(self, predicate: Callable[[], bool], within: float | None = None) -> None:
        """Wait until ``predicate`` holds: it is read again on a frame
        through any node's relay proxy, and every :data:`POLL` seconds."""
        from agentconnect_harness.cluster import WAIT  # noqa: PLC0415 (a cycle)

        async def loop() -> None:
            while True:
                proxies = [n.proxy for n in {id(n): n for n in (self, *self.peers)}.values()]
                for proxy in proxies:  # clear before checking: no pulse is lost
                    proxy.changed.clear()
                if predicate():
                    return
                waits = [asyncio.ensure_future(p.changed.wait()) for p in proxies]
                try:
                    await asyncio.wait(waits, timeout=POLL, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for w in waits:
                        w.cancel()

        await limited(loop(), WAIT if within is None else within)
