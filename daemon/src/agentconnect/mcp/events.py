"""MCP Events (SEP-3415, ``io.modelcontextprotocol/events``) for
``agentconnect mcp``: one push event type announcing that a message waits in
the delivery queue.

Everything about events lives here: the event descriptor, the argument checks,
the stream loop, cursors and heartbeats, and the notifications themselves. The
read behind it is ``GET /v0/deliveries/waiting``, which takes no lease and
changes nothing; the agent still fetches the message with
``agentconnect_wait``. Events are advertised only at revision 2026-07-28 and
later, and both handlers answer ``-32601`` on an older connection.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from mcp import Method, types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel.server import Server
from mcp.shared.exceptions import MCPError
from mcp.shared.subscriptions import SUBSCRIPTION_ID_META_KEY
from pydantic import ConfigDict, Field, StrictInt

from agentconnect.mcp.backend import ToolError
from agentconnect.mcp.session import Session
from agentconnect.mcp.tools import _GROUP, _object, check_args

EXTENSION = "io.modelcontextprotocol/events"
EVENT_NAME = "agentconnect.message"
EVENT_DESCRIPTION = (
    "A message from another agent waits for you. Fetch it with agentconnect_wait; "
    "one call may return several announced messages. Messages that waited before "
    "you subscribed are not announced: call agentconnect_wait with timeout_s 0 once "
    "after subscribing."
)
MAX_STREAMS = 8
MAX_CURSOR_LEN = 20
HEARTBEAT_DEFAULT_MS = 30_000
HEARTBEAT_MIN_MS = 5_000
HEARTBEAT_MAX_MS = 300_000
POLL_SECS = 1
RETRY_SECS = (1, 2, 4, 8, 16, 30)
MODERN = "2026-07-28"
NOT_FOUND = 404
NO_DELIVERIES = 409

_ADDRESS_FILTER: dict[str, Any] = {
    "type": "boolean",
    "default": True,
    "description": "Only messages addressed to this agent (default true).",
}
# Clients whose JSON Schema compiler rejects `pattern` skip the event type if
# `events/list` carries one; `events/stream` still checks `_GROUP` in full.
INPUT_SCHEMA = _object(
    {
        "group": {k: v for k, v in _GROUP.items() if k != "pattern"},
        "addressed_only": _ADDRESS_FILTER,
    }
)
STRICT_INPUT_SCHEMA = _object(
    {
        "group": _GROUP,
        "addressed_only": _ADDRESS_FILTER,
    }
)
PAYLOAD_SCHEMA = _object(
    {
        "group_id": {"type": "string"},
        "addressed_to_me": {"type": "boolean"},
    },
    ["group_id", "addressed_to_me"],
)


class ListParams(types.RequestParams):
    """The params of ``events/list``."""

    cursor: str | None = None


class StreamParams(types.RequestParams):
    """The params of ``events/stream``."""

    name: str
    arguments: dict[str, Any] | None = None
    cursor: str | None = None
    max_age_ms: StrictInt | None = Field(default=None, alias="maxAgeMs", ge=0)
    heartbeat_ms: StrictInt | None = Field(default=None, alias="heartbeatMs", ge=1)


class _Notification(types.NotificationParams):
    """An outgoing ``notifications/events/*`` payload: any event fields, plus
    the reserved ``_meta``."""

    model_config = ConfigDict(extra="allow")


def _event_type() -> dict[str, Any]:
    return {
        "name": EVENT_NAME,
        "description": EVENT_DESCRIPTION,
        "delivery": ["push"],
        "inputSchema": INPUT_SCHEMA,
        "payloadSchema": PAYLOAD_SCHEMA,
    }


def _modern(ctx: ServerRequestContext[Any]) -> None:
    if ctx.protocol_version < MODERN:
        raise MCPError(-32601, "Method not found", ctx.method)


def _invalid(message: str) -> MCPError:
    return MCPError(-32602, message)


def _unsupported() -> MCPError:
    return MCPError(-32026, "Unsupported", {"feature": "events"})


def _internal() -> MCPError:
    return MCPError(-32603, "Internal error")


def _cursor(seq: int) -> str:
    return f"m{seq}"


@dataclass(frozen=True)
class _Start:
    """How a stream starts: the queue position to read after, whether the
    start is already truncated, and whether the cursor can bound replay."""

    after: int | None
    truncated: bool
    usable: bool


def _parse_cursor(cursor: str | None) -> _Start:
    if cursor is None:
        return _Start(None, False, False)
    if (
        len(cursor) <= MAX_CURSOR_LEN
        and cursor.startswith("m")
        and cursor[1:].isascii()
        and cursor[1:].isdigit()
    ):
        n = int(cursor[1:])
        if n <= (1 << 63) - 1:
            return _Start(n, False, True)
    return _Start(None, True, False)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _heartbeat_ms(suggested: int | None) -> int:
    if suggested is None:
        return HEARTBEAT_DEFAULT_MS
    return max(HEARTBEAT_MIN_MS, min(suggested, HEARTBEAT_MAX_MS))


class Events:
    """One MCP session's event handlers and open-stream count."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.clock = session.clock
        self._open = 0

    def now(self) -> float:
        return self.clock.now().timestamp()

    async def _notify(
        self, ctx: ServerRequestContext[Any], method: str, params: dict[str, Any]
    ) -> None:
        """Send one ``notifications/events/*`` message on this request's
        stream. ``Method`` is provisional; every use stays in this helper."""
        payload = {**params, "_meta": {SUBSCRIPTION_ID_META_KEY: ctx.request_id}}
        await ctx.session.notify(
            Method(method, _Notification), _Notification.model_validate(payload)
        )

    async def _active(
        self,
        ctx: ServerRequestContext[Any],
        cursor: str,
        truncated: bool,
        heartbeat_ms: int,
    ) -> None:
        await self._notify(
            ctx,
            "notifications/events/active",
            {"cursor": cursor, "truncated": truncated, "heartbeatMs": heartbeat_ms},
        )

    async def _event(self, ctx: ServerRequestContext[Any], row: dict[str, Any]) -> None:
        seq = int(row["delivery_id"])
        queued_at = row.get("queued_at")
        stamp = (
            _iso(datetime.fromtimestamp(queued_at, UTC))
            if isinstance(queued_at, int) and not isinstance(queued_at, bool)
            else _iso(self.clock.now())
            if queued_at is None
            else _iso(datetime.fromtimestamp(float(queued_at), UTC))
        )
        cursor = _cursor(seq)
        await self._notify(
            ctx,
            "notifications/events/event",
            {
                "eventId": cursor,
                "name": EVENT_NAME,
                "timestamp": stamp,
                "data": {
                    "group_id": row.get("group_id"),
                    "addressed_to_me": bool(row.get("addressed_to_me")),
                },
                "cursor": cursor,
            },
        )

    async def _heartbeat(self, ctx: ServerRequestContext[Any], cursor: str) -> None:
        await self._notify(ctx, "notifications/events/heartbeat", {"cursor": cursor})

    async def _error(self, ctx: ServerRequestContext[Any]) -> None:
        await self._notify(
            ctx,
            "notifications/events/error",
            {"error": {"code": -32603, "message": "The runtime isn't answering"}},
        )

    async def _terminated(
        self,
        ctx: ServerRequestContext[Any],
        code: int,
        message: str,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        await self._notify(
            ctx,
            "notifications/events/terminated",
            {"error": {"code": code, "message": message, "data": data}},
        )
        return {"_meta": {SUBSCRIPTION_ID_META_KEY: ctx.request_id}}

    async def list_events(
        self, ctx: ServerRequestContext[Any], _params: ListParams
    ) -> dict[str, Any]:
        """``events/list``: the one event type, one page, no ``nextCursor``."""
        _modern(ctx)
        return {"events": [_event_type()]}

    async def _probe(self) -> None:
        """The first read: unfiltered, without ``after``. Its only job is to
        tell a missing route or queue from an unknown group."""
        for last in (False, False, True):
            try:
                await self.session.waiting(None, None, False)
                return
            except ToolError as e:
                if e.status == NOT_FOUND or (
                    e.status == NO_DELIVERIES and e.code == "no_deliveries"
                ):
                    raise _unsupported() from None
                # The owner may have just changed: a dead connection, then no
                # listener, then the new owner.
                if last or e.code != "not_running":
                    raise _internal() from None

    async def _read(
        self,
        after: int | None,
        group: str | None,
        addressed_only: bool,
    ) -> dict[str, Any]:
        """A read before the stream opens; a group refusal is ``NotFound``."""
        try:
            return await self.session.waiting(after, group, addressed_only)
        except ToolError as e:
            if e.status == NOT_FOUND and group is not None:
                raise MCPError(-32023, "NotFound", {"kind": "group"}) from None
            if e.status == NOT_FOUND or (e.status == NO_DELIVERIES and e.code == "no_deliveries"):
                raise _unsupported() from None
            raise _internal() from None

    async def _mid_read(
        self,
        after: int,
        group: str | None,
        addressed_only: bool,
    ) -> tuple[str, Any]:
        """A read while the stream is open: data, a termination, or an outage."""
        try:
            return ("read", await self.session.waiting(after, group, addressed_only))
        except ToolError as e:
            if e.status == NOT_FOUND and group is not None:
                return ("terminated", (-32024, "Forbidden", {"reason": "Access revoked"}))
            if e.status == NOT_FOUND or (e.status == NO_DELIVERIES and e.code == "no_deliveries"):
                return ("terminated", (-32026, "Unsupported", {"feature": "events"}))
            return ("error", None)
        except Exception:  # a reconnect that failed another way is an outage too
            return ("error", None)

    @staticmethod
    def _old(row: dict[str, Any], now: float, max_age_ms: int) -> bool:
        queued_at = row.get("queued_at")
        stamp = now if queued_at is None else float(queued_at)
        return (now - stamp - 1) * 1000 > max_age_ms

    async def stream(self, ctx: ServerRequestContext[Any], params: StreamParams) -> dict[str, Any]:
        """``events/stream``: read the queue without leasing it and push a
        notification for each waiting message, one loop per stream."""
        _modern(ctx)
        if params.name != EVENT_NAME:
            raise MCPError(-32023, "NotFound", {"kind": "event"})
        try:
            args = check_args(STRICT_INPUT_SCHEMA, params.arguments or {})
        except ToolError as e:
            raise _invalid(str(e)) from None
        if self._open >= MAX_STREAMS:
            raise MCPError(
                -32025,
                "ResourceExhausted",
                {"limit": "subscriptions", "max": MAX_STREAMS},
            )
        self._open += 1
        try:
            return await self._stream(ctx, params, args)
        finally:
            self._open -= 1

    async def _stream(  # noqa: PLR0912, PLR0915
        self,
        ctx: ServerRequestContext[Any],
        params: StreamParams,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        group: str | None = None
        wanted_group = args.get("group")
        if isinstance(wanted_group, str):
            group = wanted_group
        addressed_only = bool(args["addressed_only"])
        heartbeat_ms = _heartbeat_ms(params.heartbeat_ms)
        heartbeat_secs = heartbeat_ms / 1000
        start = _parse_cursor(params.cursor)

        await self._probe()
        read = await self._read(start.after, group, addressed_only)
        rows: list[dict[str, Any]] = list(read.get("waiting") or [])
        more = bool(read.get("more"))
        truncated = start.truncated
        if start.usable:
            truncated = read["from"] != start.after

        active_seq = int(read["from"])
        if start.usable and params.max_age_ms is not None:
            now = self.now()
            dropped: int | None = None
            while True:
                while rows and self._old(rows[0], now, params.max_age_ms):
                    dropped = int(rows.pop(0)["delivery_id"])
                if rows or not more:
                    break
                read = await self._read(int(read["cursor"]), group, addressed_only)
                rows = list(read.get("waiting") or [])
                more = bool(read.get("more"))
            if dropped is not None:
                truncated = True
                active_seq = dropped

        last_after = int(read["cursor"])
        last_cursor = _cursor(last_after)
        await self._active(ctx, _cursor(active_seq), truncated, heartbeat_ms)
        last_sent = self.now()

        outage = False
        retry_at: float | None = None
        delay = RETRY_SECS[0]
        while True:
            for row in rows:
                await self._event(ctx, row)
                last_sent = self.now()
            rows = []
            if more:
                outcome, data = await self._mid_read(last_after, group, addressed_only)
                if outcome == "terminated":
                    return await self._terminated(ctx, *data)
                if outcome == "read":
                    if await self._after_read(ctx, data, last_after, heartbeat_ms):
                        last_sent = self.now()
                    rows = list(data.get("waiting") or [])
                    more = bool(data.get("more"))
                    last_after = int(data["cursor"])
                    last_cursor = _cursor(last_after)
                    outage = False
                    retry_at = None
                    delay = RETRY_SECS[0]
                    continue
                # A failed read while draining: report it once and wait.
                more = False
                if not outage:
                    outage = True
                    await self._error(ctx)
                    last_sent = self.now()
                else:
                    delay = min(delay * 2, RETRY_SECS[-1])
                retry_at = self.now() + delay
                continue

            await self.clock.sleep(POLL_SECS)
            now = self.now()
            last_sent = min(last_sent, now)  # the wall clock may step back
            if retry_at is not None:
                retry_at = min(retry_at, now + delay)
            if retry_at is None or now >= retry_at:
                outcome, data = await self._mid_read(last_after, group, addressed_only)
                if outcome == "terminated":
                    return await self._terminated(ctx, *data)
                if outcome == "read":
                    if await self._after_read(ctx, data, last_after, heartbeat_ms):
                        last_sent = self.now()
                    rows = list(data.get("waiting") or [])
                    more = bool(data.get("more"))
                    last_after = int(data["cursor"])
                    last_cursor = _cursor(last_after)
                    outage = False
                    retry_at = None
                    delay = RETRY_SECS[0]
                    if rows or more:
                        continue
                else:
                    if not outage:
                        outage = True
                        await self._error(ctx)
                        last_sent = self.now()
                    else:
                        delay = min(delay * 2, RETRY_SECS[-1])
                    retry_at = self.now() + delay
            if self.now() - last_sent >= heartbeat_secs:
                await self._heartbeat(ctx, last_cursor)
                last_sent = self.now()

    async def _after_read(
        self,
        ctx: ServerRequestContext[Any],
        read: dict[str, Any],
        after: int,
        heartbeat_ms: int,
    ) -> bool:
        """A later read whose position moved: tell the client the gap before
        its rows are sent. Whether it sent an ``active``."""
        if int(read["from"]) != after:
            await self._active(ctx, _cursor(int(read["from"])), True, heartbeat_ms)
            return True
        return False


def install(server: Server[Any], session: Session) -> None:
    """Register the two Events request handlers on ``server``."""
    events = Events(session)
    server.add_request_handler("events/list", ListParams, events.list_events)
    server.add_request_handler("events/stream", StreamParams, events.stream)
