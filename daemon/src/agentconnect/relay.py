"""The relay link: a persistent WebSocket (SPEC §8.2) and signed REST (§8.1.1).

The WebSocket authenticates with the instance key, reconnects with
exponential backoff and jitter (timed by the injectable clock), and hands
every server frame to the daemon. Replies (``accepted``/``error``) are
matched to requests by ``msg_id``. Nothing polls: the relay pushes queued
``deliver`` frames on (re)connect and as they arrive.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import re
import time
from collections.abc import Awaitable, Callable, Coroutine
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

import httpx
import websockets
from websockets.asyncio.client import ClientConnection, connect

import agentconnect_core as ac
from agentconnect import log
from agentconnect.backoff import Backoff
from agentconnect.clock import Clock, unix_seconds
from agentconnect.limits import MAX_PAYLOAD_DEPTH, loads

LOG = log.get("agentconnect.relay")


def on_loopback(url: str) -> bool:
    """Whether ``url`` names this host: ``localhost`` or a loopback
    literal. Such a relay is reached directly, never through a proxy from
    the environment; a remote relay is reached through the one the
    environment names, which an operator may need: the WebSocket takes
    ``WSS_PROXY``, ``SOCKS_PROXY`` or ``HTTPS_PROXY`` (``websockets``), REST
    ``HTTPS_PROXY`` or ``ALL_PROXY`` (``httpx``)."""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return False
    if host is None:
        return False
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    # An IPv4-mapped address (::ffff:127.0.0.1) is its IPv4 address. Unwrapped
    # here, since `is_loopback` only says so from CPython 3.12.4 and 3.13.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


# The relay's frame limit is 2 MiB of JSON; leave headroom.
MAX_FRAME = 4 << 20
REQUEST_TIMEOUT = 30.0
NONCE_LEN = 32  # SPEC 8.2
# How far a signed request's ts may run ahead of the clock (many requests
# in one second, or the last run's); the relay allows 300 s either way.
REST_TS_LEAD_SECS = 60
# A relay that just restarted refuses signed requests for at most 300 s and
# says for how long (SPEC 8.1.1): the longest such wait a signed request sits
# out before it is signed again.
RESTART_RETRY_MAX_SECS = 310
DRAIN_KEY = "_drain"  # set on every frame handed to the daemon
# Ours, never the relay's: handed to the daemon after the relay's ``drained``,
# behind every frame of the reconnect drain, with the connection's number.
CAUGHT_UP = "_caught_up"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


#: Canonical base64url's characters (SPEC §7.1): no padding, no ``+`` or ``/``.
_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def unb64(text: str) -> bytes:
    """Canonical unpadded base64url (SPEC §7.1), decoded: each value has
    one spelling. ``ValueError`` for any other text: a character outside
    ``A-Z a-z 0-9 - _`` (padding, ``+``, ``/``, whitespace), a length that
    leaves one character over a multiple of four, or unused bits in the last
    character that aren't zero."""
    if not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        msg = "not canonical base64url"
        raise ValueError(msg)
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64(raw) != text:
        msg = "not canonical base64url"
        raise ValueError(msg)
    return raw


def group_delete_frame(group_id: str, msg_id: str) -> dict[str, Any]:
    """``group.delete`` (SPEC §8.2, §8.3): the group's sole member releases
    it at the relay. The reply's ``msg_id`` is ``msg_id``."""
    return {"t": "group.delete", "group_id": group_id, "msg_id": msg_id}


class NotConnectedError(ConnectionError):
    """The relay link is down; the request will be retried after reconnect."""


#: SPEC 8.4's error codes: all that a relay's ``code`` can say.
RELAY_CODES = frozenset(
    {
        "auth_failed",
        "epoch_conflict",
        "not_member",
        "unknown_group",
        "invite_not_open",
        "door_not_open",
        "rate_limited",
        "too_large",
        "quota_exceeded",
        "storage_full",
        "over_budget",
        "bad_request",
        "internal",
    }
)
UNREACHABLE = "relay_unreachable"  # the relay couldn't be asked
BAD_RESPONSE = "bad_response"  # its answer was no answer
OTHER = "other"  # a code SPEC 8.4 doesn't list
#: The client's own codes, never the relay's.
_OWN_CODES = frozenset({UNREACHABLE, BAD_RESPONSE})
#: The frame types a relay sends (SPEC 8.2).
_FRAME_TYPES = frozenset(
    {"challenge", "ready", "accepted", "error", "deliver", "queue_overflow", "drained"}
)


def relay_code(code: object) -> str:
    """The code a relay answered with: one SPEC 8.4 lists, or ``other``. The
    client's own codes are not a relay's to use: they are ``other`` too."""
    return code if isinstance(code, str) and code in RELAY_CODES else OTHER


def frame_type(t: object) -> str:
    """A frame's type as it may be logged: one the SPEC has, or ``other``."""
    return t if isinstance(t, str) and t in _FRAME_TYPES else OTHER


class Why(StrEnum):
    """What a relay's ``detail`` says beyond its code, where the runtime acts
    on it. The detail itself is the relay's text and goes no further."""

    #: ``rate_limited`` before the relay read the frame (SPEC 8.2): nothing
    #: was charged or delivered.
    NOT_PROCESSED = "not_processed"
    #: ``bad_request``: what was to be registered already is.
    ALREADY_EXISTS = "already_exists"
    #: ``bad_request``: the expiry isn't one the relay takes.
    EXPIRY = "expiry"


def _why(code: str, detail: str) -> Why | None:
    if code == "rate_limited" and detail in ("frame rate exceeded", "send rate exceeded"):
        return Why.NOT_PROCESSED
    if code == "bad_request" and "already exists" in detail:
        return Why.ALREADY_EXISTS
    if code == "bad_request" and "expires_at" in detail:
        return Why.EXPIRY
    return None


class RelayError(Exception):
    """An ``error`` frame or REST error from the relay (SPEC §8.4).

    The relay is untrusted and words its refusals itself. Its text ends here:
    ``code`` is one the runtime knows, or ``other``, and ``why`` is what the
    ``detail`` meant, so both can go to the log, an event, the agent or the
    human as they are."""

    def __init__(self, code: str, detail: str = "", current_epoch: object = None) -> None:
        self.code = code if code in _OWN_CODES else relay_code(code)
        super().__init__(self.code)
        self.why = _why(self.code, detail)
        #: The group's epoch now, on an epoch conflict.
        self.current_epoch = (
            current_epoch
            if isinstance(current_epoch, int) and not isinstance(current_epoch, bool)
            else None
        )
        # Seconds until a retry, when the relay says (REST `retry_after`).
        self.retry_after: int | None = None

    def told(self) -> str:
        """What a person or an agent is told of the refusal."""
        if self.code == UNREACHABLE:
            return "the relay can't be reached"
        if self.code == BAD_RESPONSE:
            return "the relay's answer can't be read"
        return f"the relay refused the request ({self.code})"


FrameHandler = Callable[[dict[str, Any]], Awaitable[None]]


class RelayLink:
    """One authenticated WebSocket to the relay, kept up until :meth:`stop`."""

    def __init__(  # noqa: PLR0913
        self,
        url: str,
        relay_host: str,
        instance: ac.Instance,
        clock: Clock,
        on_frame: FrameHandler,
        *,
        backoff: Backoff | None = None,
        on_connected: Callable[[], Coroutine[Any, Any, None]] | None = None,
        on_state: Callable[[], None] | None = None,
    ) -> None:
        self._url = url
        self._host = relay_host
        self._instance = instance
        self._clock = clock
        self._on_frame = on_frame
        self._on_connected = on_connected
        self._on_state = on_state or (lambda: None)
        self.backoff = backoff or Backoff()
        self._ws: ClientConnection | None = None
        self._pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._connected = asyncio.Event()
        self._stop = asyncio.Event()
        self.connections = 0
        self.draining = False

    @property
    def connected(self) -> bool:
        return self._connected.is_set()

    async def wait_connected(self) -> None:
        await self._connected.wait()

    async def run(self) -> None:
        """Connect, serve, and reconnect forever (until :meth:`stop`)."""
        while not self._stop.is_set():
            try:
                async with connect(
                    self._url,
                    max_size=MAX_FRAME,
                    open_timeout=10,
                    compression=None,
                    proxy=None if on_loopback(self._url) else True,
                ) as ws:
                    await self._authenticate(ws)
                    self._ws = ws
                    # Until the relay's ``drained`` frame: the reconnect drain.
                    self.draining = True
                    self.connections += 1
                    self.backoff.reset()
                    self._connected.set()
                    LOG.info("relay_connected", connections=self.connections)
                    if self._on_connected is not None:
                        asyncio.get_running_loop().create_task(self._on_connected())
                    async for raw in ws:
                        await self._dispatch(raw)
            except (OSError, websockets.WebSocketException, TimeoutError, ValueError) as e:
                LOG.info("relay_disconnected", reason=type(e).__name__)
            except Exception as e:
                # Anything else a relay frame can provoke (a bug included) must
                # not end the link for good: log the type only and reconnect.
                LOG.warning("relay_link_error", reason=type(e).__name__)
            finally:
                self._down()
            if self._stop.is_set():
                break
            delay = self.backoff.next()
            LOG.info("relay_reconnect_scheduled", delay=round(delay, 3))
            sleeping = asyncio.ensure_future(self._clock.sleep(delay))
            await asyncio.sleep(0)  # let the sleep register before announcing it
            self._on_state()
            await sleeping

    def _down(self) -> None:
        self._ws = None
        self._connected.clear()
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(NotConnectedError("relay connection lost"))
        self._pending.clear()
        self._on_state()

    async def _authenticate(self, ws: ClientConnection) -> None:
        """SPEC 8.2. Every malformed frame raises ``ValueError`` (reconnect)."""
        challenge = loads(await asyncio.wait_for(ws.recv(), REQUEST_TIMEOUT), MAX_PAYLOAD_DEPTH)
        if not isinstance(challenge, dict) or challenge.get("t") != "challenge":
            msg = "expected a challenge"
            raise ValueError(msg)
        nonce_text = challenge.get("nonce")
        if not isinstance(nonce_text, str):
            msg = "challenge without a nonce"
            raise ValueError(msg)
        try:
            nonce = unb64(nonce_text)
        except (ValueError, TypeError):
            msg = "challenge nonce is not base64url"
            raise ValueError(msg) from None
        if len(nonce) != NONCE_LEN:
            msg = "challenge nonce is not 32 bytes"
            raise ValueError(msg)
        sig = self._instance.sign_relay_challenge(nonce, self._host)
        await ws.send(
            json.dumps({"t": "auth", "sig_key": b64(self._instance.public_key), "sig": b64(sig)})
        )
        ready = loads(await asyncio.wait_for(ws.recv(), REQUEST_TIMEOUT), MAX_PAYLOAD_DEPTH)
        if (
            not isinstance(ready, dict)
            or ready.get("t") != "ready"
            or ready.get("mailbox_id") != self._instance.mailbox_id
        ):
            msg = "relay authentication failed"
            raise ValueError(msg)

    async def _dispatch(self, raw: str | bytes) -> None:
        try:
            frame = loads(raw, MAX_PAYLOAD_DEPTH)
        except (ValueError, RecursionError):  # not UTF-8 JSON, or nested too deep
            LOG.warning("relay_frame_unparsable")
            return
        if not isinstance(frame, dict):
            return
        t = frame.get("t")
        if t == "drained":
            self.draining = False
            # In order after the drain's frames: once the daemon has handled
            # it, it has seen everything the relay held for this mailbox.
            await self._on_frame({"t": CAUGHT_UP, "connection": self.connections})
            return
        if t == CAUGHT_UP:
            return  # never from the relay
        # Ours, never the relay's: was this frame queued before we connected?
        frame[DRAIN_KEY] = self.draining
        if t in ("accepted", "error"):
            fut = self._pending.pop(str(frame.get("msg_id")), None)
            if fut is not None and not fut.done():
                fut.set_result(frame)
                return
        await self._on_frame(frame)

    async def send(self, frame: dict[str, Any]) -> None:
        """Send without waiting for a reply (acks)."""
        ws = self._ws
        if ws is None:
            raise NotConnectedError("relay link is down")
        try:
            await ws.send(json.dumps(frame, separators=(",", ":")))
        except websockets.WebSocketException as e:
            # The socket is gone, but run() may not have noticed yet. Mark
            # the link down now: a caller that retries after
            # NotConnectedError then waits in wait_connected() instead of
            # failing again without yielding, which would starve the loop
            # (run() included) for good.
            if self._ws is ws:
                self._down()
            raise NotConnectedError(str(e)) from None

    async def request(
        self,
        frame: dict[str, Any],
        msg_id: str,
        *,
        on_sent: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Send a frame and wait for the ``accepted``/``error`` with ``msg_id``.
        ``on_sent`` runs once the frame was written to the socket (from then
        on the relay may have it, whatever happens to the answer).

        Raises :class:`NotConnectedError` if the link drops first (the caller
        resends the same frame after reconnecting) and :class:`RelayError`
        for an ``error`` reply.
        """
        if self._ws is None:
            raise NotConnectedError("relay link is down")
        fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = fut
        try:
            await self.send(frame)
            if on_sent is not None:
                on_sent()
            reply = await asyncio.wait_for(fut, REQUEST_TIMEOUT)
        except TimeoutError:
            raise NotConnectedError("no reply from relay") from None
        finally:
            self._pending.pop(msg_id, None)
        if reply.get("t") == "error":
            raise RelayError(
                relay_code(reply.get("code")),
                str(reply.get("detail", "")),
                reply.get("current_epoch"),
            )
        return reply

    async def kick(self) -> None:
        """Drop the current connection (it reconnects); used on shutdown."""
        ws = self._ws
        if ws is not None:
            await ws.close()

    async def stop(self) -> None:
        """Go down at once (pending requests fail, nothing new is sent),
        then close the socket."""
        self._stop.set()
        ws = self._ws
        if ws is not None:
            self._down()
            await ws.close()


class RelayRest:
    """Signed REST calls (SPEC §8.1.1): a fresh ``ts`` for every request."""

    def __init__(  # noqa: PLR0913
        self,
        base_url: str,
        relay_host: str,
        instance: ac.Instance,
        clock: Clock,
        transport: httpx.AsyncBaseTransport | None = None,
        *,
        last_ts: int = 0,
        on_ts: Callable[[int], None] | None = None,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._host = relay_host
        self._instance = instance
        self._clock = clock
        self._transport = transport
        self._last_ts = last_ts
        self._on_ts = on_ts

    def _ts(self) -> int:
        # Strictly increasing, so two requests never share a signature (each
        # signed request is single use at the relay, and Ed25519 signs the
        # same input the same way). `on_ts` stores it before the request
        # goes out, and the next run starts above it (`last_ts`), so this
        # holds across a restart in the same second too. A value far ahead of
        # the clock (it was wrong once, then put right) is dropped: the relay
        # refuses a ts more than 300 s off, and a repeat matters only within
        # that window.
        now = unix_seconds(self._clock)
        following = self._last_ts + 1
        if following > now + REST_TS_LEAD_SECS:
            LOG.warning("relay_rest_ts_reset", reason="clock_behind_last_request")
            following = now
        ts = max(now, following)
        self._last_ts = ts
        if self._on_ts is not None:
            self._on_ts(ts)
        return ts

    def authorization(self, method: str, path: str, body: bytes) -> str:
        ts = self._ts()
        sig = self._instance.sign_relay_request(method, path, ts, body, self._host)
        return f"AgentConnect-Ed25519 {b64(self._instance.public_key)}.{ts}.{b64(sig)}"

    async def _call(self, method: str, path: str, body: bytes = b"", signed: bool = True) -> Any:
        try:
            return await self._call_once(method, path, body, signed)
        except RelayError as e:
            # A relay that just restarted refuses signed requests for a
            # moment and says for how long (SPEC 8.1.1): sign again, once,
            # when it ends, rather than fail the human's request.
            wait = e.retry_after
            if not signed or e.code != "rate_limited" or wait is None:
                raise
            if wait > RESTART_RETRY_MAX_SECS:
                raise
            LOG.info("relay_restarting_retry", wait=wait)
            await self._clock.sleep(wait)
            return await self._call_once(method, path, body, signed)

    async def _call_once(self, method: str, path: str, body: bytes, signed: bool) -> Any:
        headers = {"content-type": "application/json"}
        if signed:
            headers["authorization"] = self.authorization(method, path, body)
        started = time.monotonic()
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=REQUEST_TIMEOUT,
                trust_env=not on_loopback(self._base),
            ) as http:
                resp = await http.request(method, self._base + path, content=body, headers=headers)
        except httpx.HTTPError:
            # Connection refused, DNS, timeouts: all "relay unreachable".
            raise RelayError(UNREACHABLE) from None
        LOG.debug(
            "relay_rest",
            method=method,
            status=resp.status_code,
            ms=round((time.monotonic() - started) * 1000),
        )
        try:
            data = loads(resp.content, MAX_PAYLOAD_DEPTH) if resp.content else {}
        except ValueError:
            data = None
        if not isinstance(data, dict):
            # A proxy's HTML error page, or a non-object body.
            raise RelayError("internal" if resp.status_code >= 400 else BAD_RESPONSE)  # noqa: PLR2004
        if resp.status_code >= 400:  # noqa: PLR2004
            code = data.get("code")
            err = RelayError(
                relay_code(code) if isinstance(code, str) else "internal",
                str(data.get("detail", "")),
            )
            retry_after = data.get("retry_after")
            if isinstance(retry_after, int) and not isinstance(retry_after, bool):
                err.retry_after = max(1, retry_after)
            raise err
        return data

    async def create_invite(self, meta: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(
            {**meta, "inviter_mailbox": self._instance.mailbox_id}, separators=(",", ":")
        ).encode()
        return await self._call("POST", "/v0/invites", body)

    async def revoke_invite(self, invite_id: str) -> None:
        await self._call("DELETE", f"/v0/invites/{invite_id}")

    async def invite_meta(self, invite_id: str) -> dict[str, Any]:
        return await self._call("GET", f"/v0/invites/{invite_id}", signed=False)

    async def create_door(self, door_id: str, expires_at: int) -> dict[str, Any]:
        """Register a door for this instance's mailbox (SPEC 6.6.1, 8.1)."""
        body = json.dumps(
            {
                "door_id": door_id,
                "expires_at": expires_at,
                "owner_mailbox": self._instance.mailbox_id,
            },
            separators=(",", ":"),
        ).encode()
        return await self._call("POST", "/v0/doors", body)

    async def close_door(self, door_id: str) -> None:
        """Close a door at once: from then on every knock gets ``door_not_open``."""
        await self._call("DELETE", f"/v0/doors/{door_id}")
