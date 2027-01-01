"""A WebSocket proxy in front of the real relay, one per daemon.

Honest by default. It can cut the daemon off (``partition``) and, as the
``malicious_relay``, drop, reorder, replay, inject, rewrite routing hints,
forge replies and fork the group (SPEC §12: a relay without the invite
link). Every rule is a filter over the JSON frames in one direction; a
filter returns the frames to pass on (possibly none, possibly more).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Awaitable, Callable
from typing import Any, override

import websockets
from websockets.asyncio.client import connect
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.frames import Frame as WireFrame
from websockets.frames import Opcode

# How long a connection of the proxy waits for the other side's close frame
# (websockets' default is 10 s). A relay that answers late would hold up a
# test's teardown for all of it, as seen on a loaded macOS runner.
CLOSE_WAIT = 1.0
Frame = dict[str, Any]
Filter = Callable[[Frame], list[Frame]]


class _Session:
    def __init__(self, client: ServerConnection) -> None:
        self.client = client
        #: Nothing passes any more, and nothing says so (:meth:`RelayProxy.unplug`).
        self.unplugged = False

    def unplug(self) -> None:
        self.unplugged = True
        self.client.transport.pause_reading()

    async def close(self) -> None:
        if self.unplugged:
            self.client.transport.abort()  # it reads no close frame
        await self.client.close()

    async def to_client(self, frame: Frame) -> None:
        if self.unplugged:
            return
        with contextlib.suppress(websockets.WebSocketException):
            await self.client.send(json.dumps(frame))


class RelayProxy:
    def __init__(self, upstream: str) -> None:
        self.upstream = upstream.rstrip("/") + "/v0/ws"
        self.partitioned = False
        #: Set after each frame the filters saw: what they record is state a
        #: test waits on, which no daemon's own change need follow.
        self.changed = asyncio.Event()
        self.client_filters: list[Filter] = []
        self.server_filters: list[Filter] = []
        self.delivered: list[Frame] = []  # every deliver frame passed to the daemon
        #: The ids of the application messages the daemon sent, in order and
        #: before any filter, and of the messages it acknowledged.
        self.sent_application: list[str] = []
        self.sent_application_groups: dict[str, str] = {}
        self.acked: set[str] = set()
        self.forked: list[Frame] = []  # the daemon's commits withheld by fork_own_commits
        self._forged: list[Frame] = []  # replies forged to the daemon
        self._sessions: set[_Session] = set()
        #: Each connection's request: its ``path`` and ``headers``.
        self.handshakes: list[Frame] = []
        #: The daemon's pings, each answered as it is counted.
        self.pings = 0
        self._gone = asyncio.Event()
        self._server: Server | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}"

    async def start(self) -> None:
        self._server = await serve(
            self._handle,
            "127.0.0.1",
            0,
            max_size=4 << 20,
            compression=None,
            close_timeout=CLOSE_WAIT,
            create_connection=self._counting(),
        )
        self.port = int(next(iter(self._server.sockets)).getsockname()[1])

    def _counting(self) -> type[ServerConnection]:
        """The daemon's side of a connection, whose pings are counted."""
        proxy = self

        class Counting(ServerConnection):
            @override
            def process_event(self, event: Any) -> None:
                super().process_event(event)
                if isinstance(event, WireFrame) and event.opcode is Opcode.PING:
                    proxy.pings += 1

        return Counting

    async def wait_no_sessions(self) -> None:
        """Wait until every session has finished unwinding (for tests)."""
        while self._sessions:
            self._gone.clear()
            await self._gone.wait()

    async def stop(self) -> None:
        await self.cut()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    # -- partitions ---------------------------------------------------------

    async def cut(self) -> None:
        """Partition: close the daemon's connection and refuse new ones."""
        self.partitioned = True
        for s in list(self._sessions):
            await s.close()

    def unplug(self) -> None:
        """The network goes away without closing the daemon's connection: the
        proxy reads nothing more from it and sends nothing on it, no pong and
        no close either. New connections pass."""
        for s in list(self._sessions):
            s.unplug()

    def heal(self) -> None:
        self.partitioned = False

    # -- malicious behaviour --------------------------------------------------

    async def inject(self, frame: Frame) -> None:
        """Send a frame to the daemon as if from the relay."""
        for s in list(self._sessions):
            await s.to_client(frame)

    async def replay(self, frame: Frame) -> None:
        await self.inject(json.loads(json.dumps(frame)))

    def last_delivered(self, kind: str) -> Frame:
        return next(f for f in reversed(self.delivered) if f["env"].get("kind") == kind)

    def rewrite_routing(
        self, add: list[str] | None = None, remove: list[str] | None = None
    ) -> None:
        """Rewrite the routing hints of the next commit delivered."""
        done = False

        def f(frame: Frame) -> list[Frame]:
            nonlocal done
            env = frame.get("env") or {}
            if not done and frame.get("t") == "deliver" and env.get("kind") == "commit":
                done = True
                env["routing"] = {"add": add or [], "remove": remove or []}
            return [frame]

        self.server_filters.append(f)

    def drop_deliveries(self, predicate: Callable[[Frame], bool]) -> None:
        self.server_filters.append(
            lambda fr: [] if fr.get("t") == "deliver" and predicate(fr["env"]) else [fr]
        )

    def reorder_next(self, n: int) -> None:
        """Hold the next ``n`` deliver frames and release them reversed."""
        held: list[Frame] = []

        def f(frame: Frame) -> list[Frame]:
            if frame.get("t") != "deliver" or len(held) >= n:
                return [frame]
            held.append(frame)
            if len(held) == n:
                return list(reversed(held))
            return []

        self.server_filters.append(f)

    def lose_next_commit_confirmation(self) -> Callable[[], Awaitable[None]]:
        """Forward the daemon's next commit, but answer it with a forged
        ``epoch_conflict`` and hold its fan-out copy. Awaiting the returned
        function delivers that copy (waiting for it if need be): the test
        chooses when the daemon sees it. Delivered once the daemon has acted
        on the refusal, it has discarded a commit the relay really accepted."""
        state: dict[str, Any] = {"msg_id": None, "released": False}
        held: asyncio.Queue[Frame] = asyncio.Queue()

        def client(frame: Frame) -> list[Frame]:
            env = frame.get("env") or {}
            if state["msg_id"] is None and frame.get("t") == "send" and env.get("kind") == "commit":
                state["msg_id"] = env["msg_id"]
                state["epoch"] = env["epoch"]
            return [frame]

        def server(frame: Frame) -> list[Frame]:
            target = state["msg_id"]
            if target is None:
                return [frame]
            env = frame.get("env") or {}
            if (
                frame.get("t") == "deliver"
                and env.get("msg_id") == target
                and not state["released"]
            ):
                held.put_nowait(frame)
                return []
            if frame.get("t") == "accepted" and frame.get("msg_id") == target:
                forged = {
                    "t": "error",
                    "msg_id": target,
                    "code": "epoch_conflict",
                    "detail": "forged",
                    "current_epoch": state["epoch"] + 1,
                }
                return [forged]
            return [frame]

        self.client_filters.append(client)
        self.server_filters.append(server)

        async def deliver() -> None:
            frame = await held.get()
            state["released"] = True
            await self.replay(frame)

        return deliver

    def refuse_next_delivered_commit(
        self, code: str = "epoch_conflict"
    ) -> Callable[[], Awaitable[None]]:
        """Forward the daemon's next commit and its fan-out copy, but hold
        back the relay's ``accepted``. Awaiting the returned function answers
        the send with a forged ``error`` ``code`` instead (waiting for the
        answer to have arrived): once the daemon has processed the copy, it is
        refused a commit it was already delivered. With ``code="accepted"``
        the held answer itself is delivered, late."""
        state: dict[str, Any] = {"msg_id": None, "held": False}
        refusals: asyncio.Queue[Frame] = asyncio.Queue()

        def client(frame: Frame) -> list[Frame]:
            env = frame.get("env") or {}
            if state["msg_id"] is None and frame.get("t") == "send" and env.get("kind") == "commit":
                state["msg_id"] = env["msg_id"]
                state["epoch"] = env["epoch"]
            return [frame]

        def server(frame: Frame) -> list[Frame]:
            answer = frame.get("t") == "accepted" and frame.get("msg_id") == state["msg_id"]
            if not answer or state["held"]:  # a resend after a restart is answered
                return [frame]
            state["held"] = True
            if code == "accepted":
                refusals.put_nowait(frame)
                return []
            error = {"t": "error", "msg_id": state["msg_id"], "code": code, "detail": "forged"}
            if code == "epoch_conflict":
                error["current_epoch"] = state["epoch"] + 1
            refusals.put_nowait(error)
            return []

        self.client_filters.append(client)
        self.server_filters.append(server)

        async def refuse() -> None:
            await self.inject(await refusals.get())

        return refuse

    def fail_next(
        self,
        t: str,
        code: str,
        kind: str | None = None,
        times: int = 1,
        detail: str = "forged",
    ) -> None:
        """Answer the daemon's next ``times`` frames of type ``t`` (and
        envelope ``kind``) with an ``error`` without forwarding them."""
        left = times

        def client(frame: Frame) -> list[Frame]:
            nonlocal left
            env = frame.get("env") or {}
            if left > 0 and frame.get("t") == t and (kind is None or env.get("kind") == kind):
                left -= 1
                msg_id = env.get("msg_id") if t in ("send", "join") else frame.get("msg_id")
                error = {"t": "error", "msg_id": msg_id, "code": code, "detail": detail}
                if code == "epoch_conflict":
                    error["current_epoch"] = int(env.get("epoch", 0)) + 1
                self._forged.append(error)
                return []
            return [frame]

        self.client_filters.append(client)

    def hold_welcome_until_application(self) -> asyncio.Event:
        """Deliver the next Welcome only after the first application message
        that follows it, as a relay may (they are queued independently).
        The returned event is set once the Welcome is held: send the
        application message after that, or it may overtake the Welcome and
        leave it held."""
        state: dict[str, Any] = {"held": None, "done": False}
        holding = asyncio.Event()

        def server(frame: Frame) -> list[Frame]:
            env = frame.get("env") or {}
            if state["done"] or frame.get("t") != "deliver":
                return [frame]
            if env.get("kind") == "welcome_wrapped" and state["held"] is None:
                state["held"] = frame
                holding.set()
                return []
            if state["held"] is not None and env.get("kind") == "application":
                state["done"] = True
                return [frame, state["held"]]
            return [frame]

        self.server_filters.append(server)
        return holding

    def fork_own_commits(self) -> None:
        """Fork: confirm the daemon's commits locally without forwarding
        them, so it moves to an epoch nobody else is in. The withheld
        frames are kept in ``forked``, for the relay to show to some members
        (``inject`` a ``deliver`` of the envelope)."""

        def client(frame: Frame) -> list[Frame]:
            env = frame.get("env") or {}
            if frame.get("t") == "send" and env.get("kind") == "commit":
                self.forked.append(frame)
                self._forged.append({"t": "accepted", "msg_id": env["msg_id"]})
                return []
            return [frame]

        self.client_filters.append(client)

    def fork_own(self, *kinds: str) -> None:
        """As :meth:`fork_own_commits`, for the daemon's envelopes of these
        kinds: a Welcome (``welcome_wrapped``) the relay would refuse for an
        Add it never saw, or the ``application`` messages of a member the
        relay doesn't know. They are kept in ``forked`` too, for the relay
        to show to whom it chooses."""

        def client(frame: Frame) -> list[Frame]:
            env = frame.get("env") or {}
            if frame.get("t") == "send" and env.get("kind") in kinds:
                self.forked.append(frame)
                self._forged.append({"t": "accepted", "msg_id": env["msg_id"]})
                return []
            return [frame]

        self.client_filters.append(client)

    # -- plumbing -------------------------------------------------------------

    @staticmethod
    def _apply(filters: list[Filter], frame: Frame) -> list[Frame]:
        frames = [frame]
        for f in filters:
            frames = [out for fr in frames for out in f(fr)]
        return frames

    def _note(self, frame: Frame) -> None:
        env = frame.get("env") or {}
        if frame.get("t") == "ack":
            self.acked.add(frame["msg_id"])
        elif (
            frame.get("t") == "send"
            and env.get("kind") == "application"
            and env["msg_id"] not in self.sent_application  # a retry has the same id
        ):
            self.sent_application.append(env["msg_id"])
            self.sent_application_groups[env["msg_id"]] = str(env.get("group_id") or "")

    async def _handle(self, client: ServerConnection) -> None:
        if self.partitioned:
            await client.close()
            return
        if client.request is not None:
            headers = [f"{k}: {v}" for k, v in client.request.headers.raw_items()]
            self.handshakes.append({"path": client.request.path, "headers": headers})
        session = _Session(client)
        self._sessions.add(session)
        try:
            async with connect(
                self.upstream, max_size=4 << 20, compression=None, close_timeout=CLOSE_WAIT
            ) as upstream:

                async def c2s() -> None:
                    async for raw in client:
                        frame = json.loads(raw)
                        self._note(frame)
                        for fr in self._apply(self.client_filters, frame):
                            await upstream.send(json.dumps(fr))
                        while self._forged:
                            await session.to_client(self._forged.pop(0))
                        self.changed.set()

                async def s2c() -> None:
                    async for raw in upstream:
                        for fr in self._apply(self.server_filters, json.loads(raw)):
                            if fr.get("t") == "deliver" and not session.unplugged:
                                self.delivered.append(fr)
                            await session.to_client(fr)
                        self.changed.set()

                tasks = [asyncio.ensure_future(c2s()), asyncio.ensure_future(s2c())]
                _, rest = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for t in rest:
                    t.cancel()
                for t in tasks:
                    with contextlib.suppress(asyncio.CancelledError, websockets.WebSocketException):
                        await t
        except (OSError, websockets.WebSocketException):
            pass
        finally:
            self._sessions.discard(session)
            await session.close()
            self._gone.set()


class RefusingRest:
    """A relay's REST side that refuses every request with ``status`` and
    ``answer``, whatever is asked. The WebSocket proxy doesn't pass REST on:
    a node is given this one's URL instead (``Cluster.rest_url``)."""

    def __init__(self) -> None:
        self.status = 400
        self.answer: Frame = {"code": "bad_request", "detail": "forged"}
        self._server: asyncio.Server | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").lower()
            for line in head.split("\r\n"):
                name, _, value = line.partition(":")
                if name == "content-length":
                    await reader.readexactly(int(value))
            body = json.dumps(self.answer).encode()
            writer.write(
                f"HTTP/1.1 {self.status} Refused\r\ncontent-type: application/json\r\n"
                f"content-length: {len(body)}\r\nconnection: close\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        writer.close()


class RestProxy:
    """The relay's REST side as it is, keeping what it is asked
    (``Cluster.rest_url``)."""

    def __init__(self, port: int) -> None:
        #: Each request: its ``method``, its ``path``, its ``headers`` (whole
        #: lines) and its ``body``, as text.
        self.requests: list[Frame] = []
        self._relay_port = port
        self._port = 0
        self._server: asyncio.Server | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self._port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()

    def _answers(self, method: str, path: str) -> bool:
        """Whether this request reaches the relay; without, no answer comes."""
        return bool(method and path)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """One request a connection: the relay closes it after its answer."""
        relay: asyncio.StreamWriter | None = None
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
            lines = [
                ln for ln in head.split("\r\n") if ln and not ln.lower().startswith("connection:")
            ]
            length = next(
                (
                    v
                    for k, _, v in (ln.partition(":") for ln in lines)
                    if k.lower() == "content-length"
                ),
                "0",
            )
            body = await reader.readexactly(int(length))
            method, path = lines[0].split()[:2]
            self.requests.append(
                {"method": method, "path": path, "headers": lines[1:], "body": body.decode()}
            )
            if self._answers(method, path):
                answer, relay = await asyncio.open_connection("127.0.0.1", self._relay_port)
                relay.write(
                    "\r\n".join([*lines, "Connection: close", "", ""]).encode("latin-1") + body
                )
                writer.write(await answer.read())
                await writer.drain()
        for w in (relay, writer):
            if w is not None:
                w.close()


class UnrevokableRest(RestProxy):
    """The relay's REST side as it is, but for revoking invites: while
    ``down``, that gets no answer."""

    def __init__(self, port: int) -> None:
        super().__init__(port)
        self.down = True
        #: The invites it was asked to revoke.
        self.revokes: list[str] = []

    @override
    def _answers(self, method: str, path: str) -> bool:
        revoke = method == "DELETE" and path.startswith("/v0/invites/")
        if revoke:
            self.revokes.append(path.removeprefix("/v0/invites/"))
        return not (self.down and revoke)
