"""The A2A adapter: lets an A2A v1.0 server agent take part in groups
without knowing about AgentConnect (docs/adapters/a2a.md).

**Direction 1, inbound.** A message that triggers this member (SPEC §9.3,
``addressed_to_me``) becomes a ``SendStreamingMessage`` call (``SendMessage``
when the agent doesn't stream) on the local agent, with ``contextId`` = the
group and the SPEC §10.1 framing in ``metadata``. Messages that don't
trigger it are kept, bounded, and handed over with the next call as
``metadata.context_messages``. What the agent streams back goes to the group
as ``a2a.task_status`` / ``a2a.task_artifact`` / ``a2a.message`` with
``reply_to`` = the triggering ``msg_id`` (SPEC §10.3), to the whole group
(``to: ["*"]``) with the requester as the only ``addressee`` (SPEC §9.3).
A follow-up that names one of the agent's tasks (``input-required``)
continues it; an ``a2a.task_cancel`` from the task's requester cancels it.

**Direction 2, the facade** (:mod:`.facade`): a local A2A client talks to
the group through a server on ``127.0.0.1``.

**At least once.** The daemon may repeat a delivery or an event (ADR-004);
both are deduplicated here by sender and ``msg_id`` (as the inbox does) and
by ``event_id`` (:mod:`.seen`), so the agent never sees one twice. The
message sent to the agent also has a ``messageId`` derived from the sender
and the ``msg_id`` (:func:`message_id`), for the crash window between the
agent accepting it and the adapter recording that.

Peer content is untrusted. It goes to the agent as data with the framing in
``metadata``; the peer's own ``metadata`` is nested under
``metadata.peer_metadata`` so it can't overwrite the framing, and nothing a
peer sends changes this adapter's configuration or the agent's credentials.
Logs carry tags and error types, never bodies.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
from collections import OrderedDict
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Collection, Coroutine, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx
from a2a.client import (
    A2ACardResolver,
    A2AClientError,
    Client,
    ClientCallContext,
    ClientConfig,
    ClientFactory,
)
from a2a.types import (
    AgentCard,
    CancelTaskRequest,
    Message,
    Part,
    Role,
    SendMessageRequest,
    StreamResponse,
)
from a2a.utils.errors import A2AError, UnsupportedOperationError
from google.protobuf.json_format import ParseError
from jwt import PyJWK

from agentconnect import log
from agentconnect.a2a_adapter import cards, convert
from agentconnect.a2a_adapter.context import Context, MemoryContext, NodeContext, NodeStore
from agentconnect.a2a_adapter.facade import Facade
from agentconnect.a2a_adapter.open_tasks import OpenTasks, Turn
from agentconnect.a2a_adapter.seen import Seen
from agentconnect.adapter import (
    Capabilities,
    CardUnavailable,
    Delivery,
    DeliveryResult,
    Event,
    GroupView,
    OutboundSend,
    Sender,
)
from agentconnect.config import ConfigError
from agentconnect.isolation import facade_uids, receiver_uids, resolve_gid, restricted_receiver_uids
from agentconnect.sockets import PeerMismatchError, receiver_async_transport
from agentconnect.tasks import cancel_and_wait

if TYPE_CHECKING:
    from agentconnect.config import Config

LOG = log.get("a2a")
FACADE_TOKEN_FILE = "a2a-facade-token"  # noqa: S105 - a file name
MAX_CONTEXT_ENTRY = 64 * 1024  # bytes of JSON; bigger context entries are summarised
MAX_TASKS = 1024  # local agent tasks kept in memory (a cache of the database's)
TASKS_PER_PEER = 64  # tasks kept per requesting instance in the database
# No limit on the connections themselves: what may hold one open is limited by
# group and peer (open_tasks), and at a limit of the pool's own a cancel or
# another group's message would wait for a task that may never end.
CONNECTIONS = httpx.Limits(max_connections=None, max_keepalive_connections=20, keepalive_expiry=5.0)
# Each limit below is set for the call and for its HTTP request: a
# cancellation that comes just as the connection opens is swallowed under the
# HTTP client, whose own reads have no limit, and the call would never end.
CARD_TIMEOUT = 5.0
# Starting daemon and agent together shouldn't log a card warning that clears a
# moment later: unreachable probes in the first seconds stay in status only.
STARTUP_QUIET_SECS = 2.0
# After a try to load the card failed, the next waits this long, unless a message
# for the agent or a person's status needs it.
CARD_PAUSE = 5.0
# How long the local agent has to answer a cancel, and how often one it
# doesn't settle is sent while the agent is up.
CANCEL_TIMEOUT = 10.0
CANCEL_TRIES = 5
# HTTP statuses that say "not now" rather than "no": a request timeout, too
# many requests, and a gateway whose agent is down.
_TRY_LATER = frozenset({408, 429, 502, 503, 504})


def _connection_dropped(e: BaseException) -> bool:
    """Whether a call failed because its connection went away under it
    (read, write or protocol error), not because the agent couldn't be
    reached or answered with an error."""
    return isinstance(e.__cause__, (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError))


def _answered(e: Exception) -> bool:
    """Whether a failed call got the agent's answer: a protocol error, an
    HTTP error, or a reply the client can't read. A network error, a timeout
    and a status that says to try later are none."""
    if isinstance(e, A2AError) and not isinstance(e, A2AClientError):
        return True
    if isinstance(e, TimeoutError):
        return False
    cause = e if isinstance(e, httpx.HTTPError) else e.__cause__
    if isinstance(cause, httpx.HTTPStatusError):
        return cause.response.status_code not in _TRY_LATER
    return not isinstance(cause, httpx.TransportError)


def _failure(e: BaseException) -> dict[str, Any]:
    """What a failed call to the local agent says about itself, for the
    log: the error's class, the class of the network or HTTP error under it,
    and the HTTP status if there was one. Never a URL or a body."""
    cause = e.__cause__
    return {
        "error": type(e).__name__,
        "cause": None if cause is None else type(cause).__name__,
        "status": cause.response.status_code if isinstance(cause, httpx.HTTPStatusError) else None,
    }


#: The restricted agent's base URL: its socket carries plain HTTP, so this
#: gives only the Host header and the paths.
RESTRICTED_URL = "http://localhost"


@dataclass(frozen=True)
class A2AOptions:
    """The adapter's configuration (``[a2a]`` in config.toml)."""

    local_agent_url: str | None = None
    # A Unix socket every request to the local agent goes to, served by one
    # of receiver_uids (SR-10); local_agent_url then gives Host and paths.
    local_agent_socket: Path | None = None
    receiver_uids: frozenset[int] = frozenset()
    local_agent_token: str | None = field(default=None, repr=False)
    card_keys: Mapping[str, PyJWK] = field(default_factory=dict, repr=False)
    facade_port: int | None = None  # None: no facade; 0: any free port
    # The facade on a Unix socket instead, open to facade_uids only; created
    # 0660 with the group facade_gid when set (separate-OS-user mode).
    facade_socket: Path | None = None
    facade_uids: frozenset[int] = frozenset()
    facade_gid: int | None = None
    context_messages: int = 20
    frame_text: bool = True
    reply_timeout: float = 600.0
    data_dir: Path | None = None

    @staticmethod
    def from_config(config: Config) -> A2AOptions:
        file = config.a2a_local_agent_token_file
        token = None if file is None else _read_token(file)
        return A2AOptions(
            local_agent_url=config.a2a_local_agent_url,
            local_agent_socket=config.a2a_local_agent_socket,
            receiver_uids=receiver_uids(config),
            local_agent_token=token,
            card_keys=cards.load_jwks(config.a2a_card_keys_file),
            facade_port=config.a2a_facade_port if config.a2a_facade_port > 0 else None,
            facade_socket=config.a2a_facade_socket,
            facade_uids=facade_uids(config),
            facade_gid=resolve_gid(config.isolation_group) if config.isolation else None,
            context_messages=config.a2a_context_messages,
            frame_text=config.a2a_frame_text,
            reply_timeout=float(config.a2a_reply_timeout),
            data_dir=config.data_dir,
        )

    @staticmethod
    def restricted_from_config(config: Config) -> A2AOptions:
        """The restricted tier's agent: on its socket, served by a restricted
        user, with no facade, token or other setting of the main agent's.
        The socket carries plain HTTP; the URL gives only Host and paths."""
        return A2AOptions(
            local_agent_url=RESTRICTED_URL,
            local_agent_socket=config.a2a_restricted_socket,
            receiver_uids=restricted_receiver_uids(config),
            card_keys=cards.load_jwks(config.a2a_card_keys_file),
            context_messages=config.a2a_context_messages,
            frame_text=config.a2a_frame_text,
            reply_timeout=float(config.a2a_reply_timeout),
        )


@dataclass(frozen=True)
class TaskRef:
    """One of the local agent's tasks: the group and the member it runs for."""

    group_id: str
    requester: str
    instance: str
    trigger: str


def _seen_key(sender: str, msg_id: str) -> str:
    """By sender too: a msg_id is its sender's, so another member reusing
    it must not pass for a redelivery and hide the first message."""
    return f"{sender}\0{msg_id}"


def message_id(d: Delivery) -> str:
    """The ``messageId`` the local agent sees: ``ac-`` and 22 base64url
    characters of SHA-256(sender, msg_id). The same for every redelivery,
    and different for another sender's message with the same msg_id."""
    digest = hashlib.sha256(f"{d.sender.identity}\0{d.msg_id}".encode()).digest()
    return "ac-" + base64.urlsafe_b64encode(digest[:16]).rstrip(b"=").decode()


class A2AAdapter:
    """See the module docstring."""

    # The restricted tier's agent (ADR-007 Decision 6): its groups only.
    restricted = False
    #: The local agent answers a message when it is done with it, however long
    #: that takes; what else a delivery asks of it has a limit of its own. The
    #: runtime's handler timeout would send the agent the message again.
    times_deliveries = True

    def __init__(self, options: A2AOptions, name: str = "a2a", *, restricted: bool = False) -> None:
        self.name = name
        self.restricted = restricted
        self.options = options
        self._seen_store: Seen | None = None
        self._send: OutboundSend | None = None
        self._http: httpx.AsyncClient | None = None
        self._client: Client | None = None
        self._plain: Client | None = None
        self._card: AgentCard | None = None
        self._card_json: dict[str, Any] | None = None
        self._card_unavailable: CardUnavailable | None = None
        self._card_load: asyncio.Task[bool] | None = None
        self._quiet_until: float = 0.0
        self._starting_card = False
        # No try of its own accord before this time, and the one that waits for it.
        self._card_pause_ends = 0.0
        self._card_later: asyncio.TimerHandle | None = None
        # The card is loaded, and a join wanted it fresh during that pause.
        self._card_stale = False
        # What the log said last of a card that didn't load.
        self._card_logged: tuple[str, str] | None = None
        self._closed = False
        self._groups: dict[str, GroupView] = {}
        self._cards: dict[str, dict[str, AgentCard]] = {}
        self._peers: dict[str, set[str]] = {}
        # What each group's next message to the agent takes along.
        self._context: Context = MemoryContext()
        self._tasks: OrderedDict[str, TaskRef] = OrderedDict()
        # The daemon's encrypted store, or the Rust node's, where the task map
        # outlives a restart, and the runtime's time for its entries.
        self._store: NodeStore | None = None
        self._now: Callable[[], int] | None = None
        # Per group: the cancel being delivered and how often it was sent.
        self._cancel_tries: dict[str, tuple[str, int]] = {}
        # The groups whose last cancel was given up: the next ones are sent
        # once each, until the agent answers one.
        self._cancels_unsettled: set[str] = set()
        self._running: set[asyncio.Task[Any]] = set()
        self._open = OpenTasks()
        self.facade: Facade | None = None
        self.facade_token: str | None = None
        self._deliverable: Callable[[Delivery], bool] | None = None
        self._capabilities_changed: Callable[[], None] | None = None

    def bind_capabilities_changed(self, notify: Callable[[], None]) -> None:
        """Called by a host that keeps the adapters' capabilities rather than
        asking each time (the Rust runtime's node): ``notify`` is called when
        they change, which is when the local agent's card loads after start.
        The host reads :meth:`capabilities` then."""
        self._capabilities_changed = notify

    def bind_node_store(self, store: NodeStore) -> None:
        """The node's store, which keeps the seen set, the task map and the
        context, and the node withdraws from it itself, so it never calls
        :meth:`withdraw`. The entries are stamped with the node's time."""
        self._store = store
        self._seen_store = Seen(store)
        self._context = NodeContext(store)
        self._now = store.now

    def _task(self, task_id: str) -> TaskRef | None:
        """One of the local agent's tasks, in memory or, after a restart,
        in the daemon's database. None for an id with a NUL (``_task_key``)."""
        if "\0" in task_id:
            return None
        ref = self._tasks.get(task_id)
        if ref is None and self._store is not None:
            row = self._store.a2a_task(self._task_key(task_id))
            ref = None if row is None else TaskRef(*row)
        return ref

    def asked(self, d: Delivery, request: str) -> bool:
        """Whether the request ``request`` this daemon sent asked the member
        (and instance) that sent ``d`` (SPEC 9.3, the daemon's record of its
        requests). Without the daemon's store (tests), every member."""
        return self._store is None or self._store.request_asks(
            d.group_id, request, d.sender.identity, d.sender.instance_id
        )

    def _task_key(self, task_id: str) -> str:
        """The task map's key: the restricted agent's apart, so a task id it
        picks can't replace or find the main agent's task of that id. The
        prefix is in-band, so a task id with a NUL is never kept or found:
        otherwise the main agent could name the restricted agent's key."""
        return f"restricted\0{task_id}" if self.restricted else task_id

    def _keep_task(self, task_id: str, ref: TaskRef) -> None:
        if "\0" in task_id:
            LOG.warning("a2a_task_id_refused", group=log.hid(ref.group_id))
            return
        self._tasks[task_id] = ref
        self._tasks.move_to_end(task_id)
        while len(self._tasks) > MAX_TASKS:
            self._tasks.popitem(last=False)
        if self._store is not None and self._now is not None:
            self._store.a2a_task_put(
                self._task_key(task_id),
                group_id=ref.group_id,
                requester=ref.requester,
                instance=ref.instance,
                msg_id=ref.trigger,
                now=self._now(),
                keep=TASKS_PER_PEER,
            )

    @property
    def _seen(self) -> Seen:
        # In the daemon's encrypted database once it is bound (bind_node_store);
        # in memory without it (unit use).
        if self._seen_store is None:
            self._seen_store = Seen(self._store)
        return self._seen_store

    # -- Adapter protocol ----------------------------------------------------

    def capabilities(self) -> Capabilities:
        return Capabilities(
            accepts=["text", "data"],
            originates=True,
            agent_card=self._card_json,
            card_expected=self.options.local_agent_url is not None,
            card_unavailable=None if self._card_json is not None else self._card_unavailable,
            # The facade alone answers nothing: it is triggered only by
            # replies to its own requests.
            answers=self.options.local_agent_url is not None,
        )

    async def on_outbound(self, send: OutboundSend) -> None:
        self._send = send
        await self.start()

    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        self._groups[group.group_id] = group
        if self.handled(sender.identity, inner.msg_id):
            return DeliveryResult.ACK  # redelivered (at least once)
        self._peers.setdefault(group.group_id, set()).add(sender.identity)
        result = await self._handle(group, inner)
        if result is DeliveryResult.ACK and not self.handled(sender.identity, inner.msg_id):
            self._seen.add("m", _seen_key(sender.identity, inner.msg_id))
        return result

    def handled(self, sender: str, msg_id: str) -> bool:
        """Whether this sender's message ``msg_id`` was handled already."""
        return self._seen.has("m", _seen_key(sender, msg_id))

    async def on_event(self, group: GroupView | None, event: Event) -> None:
        if group is not None:
            self._groups[group.group_id] = group
        if event.event_id and self._seen.has("e", event.event_id):
            return
        gid = event.group_id
        identity = event.data.get("identity")
        if gid is not None and isinstance(identity, str):
            if event.type == "member_joined":
                self._peers.setdefault(gid, set()).add(identity)
                self._open.back(gid, identity)
            elif event.type in ("member_left", "member_removed"):
                self._peers.get(gid, set()).discard(identity)
                self._cards.get(gid, {}).pop(identity, None)
                self._open.drop(gid, identity, freed=event.type == "member_removed")
        if self.facade is not None:
            self._facade_event(gid, event)
        if event.type in ("member_joined", "instance_joined"):
            self._try_card_soon()
        if gid is not None and event.type == "joined":
            self._open.back(gid)  # before the card: messages don't wait for it
        if event.type == "joined" and self.options.local_agent_url is not None:
            # SPEC: the card goes out on join; fetch it fresh first.
            await self._reload_card()
        if gid is not None and event.type in ("removed", "left"):
            self._forget(gid, left=event.type == "left")
        if event.event_id:
            self._seen.add("e", event.event_id)

    # -- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        # a2a-sdk logs card contents and events at INFO/DEBUG: peer content.
        logging.getLogger("a2a").setLevel(logging.ERROR)
        self._closed = False
        if self.options.local_agent_url is not None and self._http is None:
            headers = {}
            if self.options.local_agent_token is not None:
                headers["Authorization"] = f"Bearer {self.options.local_agent_token}"
            uds = self.options.local_agent_socket
            transport = (
                None
                if uds is None
                else receiver_async_transport(uds, self.options.receiver_uids, limits=CONNECTIONS)
            )
            # No read timeout: a stream may stay quiet while the agent works.
            # No environment proxies and no redirects: the token and the
            # messages go to local_agent_url (or its socket) and nowhere else.
            self._http = httpx.AsyncClient(
                headers=headers,
                timeout=httpx.Timeout(30.0, read=None),
                transport=transport,
                limits=CONNECTIONS,
                trust_env=False,
                follow_redirects=False,
            )
            self._quiet_until = asyncio.get_running_loop().time() + STARTUP_QUIET_SECS
            self._starting_card = True
            try:
                await self._load_card()
            finally:
                self._starting_card = False
            if not self._can_load():
                return  # closed during the try: nothing may open now
        on_socket = self.options.facade_socket is not None
        if (self.options.facade_port is not None or on_socket) and self.facade is None:
            self.facade_token = self._facade_token()
            facade = Facade(
                self,
                self.facade_token,
                self.options.facade_port or 0,
                path=self.options.facade_socket,
                uids=self.options.facade_uids,
                gid=self.options.facade_gid,
            )
            await facade.start()
            self.facade = facade
            LOG.info(
                "a2a_facade_started", transport="unix" if on_socket else "tcp", port=facade.port
            )

    async def close(self) -> None:
        """Called by ``Engine.stop``."""
        await self.aclose()

    async def aclose(self) -> None:
        self._closed = True
        if self._card_later is not None:
            self._card_later.cancel()
            self._card_later = None
        try:
            await cancel_and_wait(*self._running, ignore=(Exception,))
        finally:
            try:
                if self.facade is not None:
                    await self.facade.stop()
                    self.facade = None
                if self._http is not None:
                    await self._http.aclose()
                    self._http = None
            finally:
                if self._seen_store is not None:
                    self._seen_store.close()
                    self._seen_store = None

    def _facade_token(self) -> str:
        if self.options.data_dir is None:
            return secrets.token_urlsafe(32)
        from agentconnect.tokens import load_token  # noqa: PLC0415 - avoid an import cycle

        return load_token(self.options.data_dir / FACADE_TOKEN_FILE)

    # -- for the facade --------------------------------------------------------

    def group_info(self, group_id: str) -> GroupView | None:
        return self._groups.get(group_id)

    def has_group(self, group_id: str) -> bool:
        if group_id in self._groups or group_id in self._peers:
            return True
        if self._store is None:
            return False
        try:
            return self._store.has_group(group_id)
        except RuntimeError:
            return False

    def peers(self, group_id: str) -> set[str]:
        return set(self._peers.get(group_id, set()))

    def peer_cards(self, group_id: str) -> dict[str, AgentCard]:
        return dict(self._cards.get(group_id, {}))

    async def send_to_group(  # noqa: PLR0913 - keyword-only options
        self,
        group_id: str,
        body: dict[str, Any],
        to: list[str],
        *,
        kind: str = "a2a.message",
        instance: str | None = None,
        addressee: list[str] | None = None,
    ) -> str:
        if self._send is None:
            msg = "the adapter has not been started"
            raise RuntimeError(msg)
        self._try_card_soon()
        if addressee is None:
            return await self._send(group_id, body, to=to, kind=kind, instance=instance)
        return await self._send(
            group_id, body, to=to, kind=kind, instance=instance, addressee=addressee
        )

    def _facade_event(self, gid: str | None, event: Event) -> None:
        if self.facade is None:
            return
        if event.type in ("send_approved", "send_failed"):
            hold_id = event.data.get("hold_id")
            if isinstance(hold_id, str):
                self.facade.decided(hold_id, str(event.data.get("code", "approved")))

    def facade_pause(self, group_id: str) -> str | None:
        """If a new facade call in ``group_id`` must be refused before sending
        (its own hop is past ``max_agent_turns``), the runtime's message."""
        if self._store is None:
            return None
        try:
            return self._store.facade_pause(group_id)
        except RuntimeError:
            return None

    def pause_text(self, group_id: str, reason: str) -> str:
        """What a facade caller is told when the asked member's pause ends its call."""
        import agentconnect_core as ac  # noqa: PLC0415

        if self._store is not None:
            try:
                return self._store.pause_text(group_id, reason)
            except RuntimeError:
                pass
        return ac.pause_message(reason, None, group_id)

    # -- inbound -------------------------------------------------------------

    async def _handle(self, group: GroupView, d: Delivery) -> DeliveryResult:
        if d.kind == "a2a.agent_card":
            self._keep_card(d)
            return DeliveryResult.ACK
        if self.facade is not None and self.facade.route_reply(d):
            return DeliveryResult.ACK
        if d.kind == "a2a.task_cancel":
            return await self._maybe_cancel(d)
        if d.kind != "a2a.message" or self.options.local_agent_url is None:
            return DeliveryResult.ACK
        if not d.addressed_to_me:
            self._remember(d)
            return DeliveryResult.ACK
        return await self._trigger(group, d)

    def _keep_card(self, d: Delivery) -> None:
        card = convert.parse_card(d.body)
        if card is None:
            return
        if cards.signature_status(card, self.options.card_keys) == "invalid":
            LOG.warning("a2a_peer_card_invalid", group=log.hid(d.group_id))
            return
        self._cards.setdefault(d.group_id, {})[d.sender.identity] = card

    def _remember(self, d: Delivery) -> None:
        entry: dict[str, Any] = {
            "msg_id": d.msg_id,
            "sender": d.sender.identity,
            "short_id": d.sender.short_id,
            "sender_name": d.sender.display_name or "",
            "to": d.to,
            "hop": d.hop,
            "parts": convert.to_json(convert.parse_message(d.body)).get("parts", []),
        }
        if len(json.dumps(entry)) > MAX_CONTEXT_ENTRY:
            entry = {k: v for k, v in entry.items() if k != "parts"} | {"omitted": "too_large"}
        self._context.keep(d, entry, max(self.options.context_messages, 0))

    def withdraw(
        self, group_id: str, identity: str, instances: Collection[str] | None = None
    ) -> list[dict[str, Any]]:
        """Forget ``identity``'s messages (only its ``instances``', when
        given) kept as context for the next message to the local agent in
        ``group_id`` (:class:`~agentconnect.adapter.Withdraws`)."""
        gone = self._context.withdraw(group_id, identity, instances)
        return [
            {"msg_id": str(e["msg_id"]), "kind": "a2a.message", "size": len(json.dumps(e))}
            for e in gone
        ]

    def kept_senders(self, group_id: str) -> set[str]:
        """Whose messages are kept as context in ``group_id``
        (:class:`~agentconnect.adapter.KeepsInMemory`)."""
        return {str(entry["sender"]) for entry in self._context.entries(group_id)}

    def _local_message(self, d: Delivery) -> Message:
        peer = convert.parse_message(d.body)
        msg = Message(role=Role.ROLE_USER, message_id=message_id(d), context_id=d.group_id)
        # The notice goes first unless the adapter (a2a.frame_text) or the
        # group's safety policy (frame_text) turned it off.
        framed = self.options.frame_text and d.frame_text
        if framed:
            msg.parts.append(Part(text=d.framed_text()))
        msg.parts.extend(peer.parts)
        ref = self._task(peer.task_id) if peer.task_id else None
        if ref is not None and ref.group_id == d.group_id and ref.requester == d.sender.identity:
            msg.task_id = peer.task_id  # a follow-up on one of the agent's tasks
        sender_meta: dict[str, Any] = {
            "identity": d.sender.identity,
            "instance_id": d.sender.instance_id,
            "display_name": d.sender.display_name,
            "verified": d.sender.verified,
            "trust": d.sender.trust,
            "anchor": d.sender.anchor,
            "new_since_verified": d.sender.new_since_verified,
            "short_id": d.sender.short_id,
        }
        if d.sender.name_when_verified is not None:
            sender_meta["name_when_verified"] = d.sender.name_when_verified
        if not d.sender.verified_name_recorded:
            sender_meta["verified_name_recorded"] = False
        meta: dict[str, Any] = {
            "untrusted": True,
            "scope": d.scope,
            "frame_text": framed,
            "notice": d.framed_text(),
            "sender": sender_meta,
            "to": list(d.to),
            "addressed_to_me": d.addressed_to_me,
            "trust_state": dict(d.trust_state),
            "group_id": d.group_id,
            "msg_id": d.msg_id,
            "hop": d.hop,
            "origin": d.origin,
        }
        context = self._context.entries(d.group_id)
        if context:
            meta["context_messages"] = context
        peer_meta = convert.to_json(peer).get("metadata")
        if peer_meta:
            meta["peer_metadata"] = peer_meta
        if peer.message_id:
            meta["peer_message_id"] = peer.message_id
        msg.metadata.update(meta)
        return msg

    async def _ensure_client(self) -> bool:
        return self._client is not None or await self._load_card()

    def bind_deliverable(self, check: Callable[[Delivery], bool]) -> None:
        """Called by the runtime at start: whether a delivery may still go to
        the local agent. The first call waits for the agent's card; a
        delivery dropped meanwhile (its sender's connection ended) is
        checked again before it is sent."""
        self._deliverable = check

    async def _trigger(self, group: GroupView, d: Delivery) -> DeliveryResult:
        if not await self._ensure_client() or self._client is None or self._plain is None:
            return DeliveryResult.RETRY  # the local agent is unreachable for now
        earlier = False
        if self._store is not None:
            now = self._store.sender_now(d.group_id, d.sender.identity, d.msg_id)
            self._open.sender(d.group_id, d.sender.identity, now)
            earlier = now == "returned"
        turn = self._open.turn(d.group_id, d.sender.identity, earlier=earlier)
        allowed = self._open.patience(d.group_id, d.sender.identity, earlier=earlier)
        patience = asyncio.timeout(allowed)
        began = asyncio.get_running_loop().time()
        try:
            if not await turn.begin():
                return self._drop_gone(d)
            async with patience:
                return await self._ask(self._client, self._plain, group, d, turn)
        except TimeoutError:
            if not patience.expired():
                raise
            # The agent was given it, and nobody waits for the answer. The
            # sender, which is gone, had its time: its next ones are dropped.
            self._open.give_up(turn.group_id, turn.peer, earlier=turn.earlier)
            return DeliveryResult.ACK
        except asyncio.CancelledError:
            if not turn.was_dropped():
                raise
            if self._open.gone(turn.group_id, turn.peer, earlier=turn.earlier):
                return self._drop_gone(d)
            # The agent has it already: it doesn't get it twice.
            return DeliveryResult.ACK
        finally:
            if allowed is not None:  # a member's time doesn't count, if it goes meanwhile
                took = asyncio.get_running_loop().time() - began
                self._open.spent(turn.group_id, turn.peer, took, earlier=turn.earlier)
            turn.sent()

    @staticmethod
    def _drop_gone(d: Delivery) -> DeliveryResult:
        LOG.warning(
            "a2a_message_dropped",
            group=log.hid(d.group_id),
            msg=log.hid(d.msg_id),
            reason="sender_gone",
        )
        return DeliveryResult.ACK

    async def _ask(
        self, client: Client, plain: Client, group: GroupView, d: Delivery, turn: Turn
    ) -> DeliveryResult:
        """Send ``d`` to the local agent. ``turn`` is told what forwards the
        agent's answer, if there is one."""
        if self._deliverable is not None and not self._deliverable(d):
            return DeliveryResult.ACK  # dropped meanwhile: the local agent never sees it
        request = SendMessageRequest(message=self._local_message(d))
        try:
            try:
                first, stream = await self._send_local(client, plain, request)
            except A2AClientError as e:
                if not _connection_dropped(e):
                    raise
                # The connection failed under the request: the agent closed
                # a pooled keep-alive connection as the request went out on
                # it (uvicorn closes one idle for 5 s). Send it once more,
                # on a new connection, as a RETRY would later.
                first, stream = await self._send_local(client, plain, request)
        except A2AClientError as e:
            refused = _refusal(e)
            if refused is not None:
                LOG.warning("a2a_receiver_refused", reason=str(refused))
            LOG.warning("a2a_local_unreachable", group=log.hid(group.group_id), **_failure(e))
            return DeliveryResult.RETRY
        except A2AError as e:
            # A protocol error is the agent's answer, not a transient failure:
            # retrying would block every later delivery.
            LOG.warning("a2a_local_refused", group=log.hid(group.group_id), error=type(e).__name__)
            return DeliveryResult.ACK
        LOG.info("a2a_triggered", group=log.hid(group.group_id), msg=log.hid(d.msg_id))
        # The answer first: it is the group's even when the message can't be
        # recorded as handled, and comes again.
        if first is not None:
            turn.answered(self._spawn(self._forward(d, turn, first, stream)))
        self._context.told(d.group_id, self._seen, _seen_key(d.sender.identity, d.msg_id))
        return DeliveryResult.ACK

    @staticmethod
    async def _send_local(
        client: Client, plain: Client, request: SendMessageRequest
    ) -> tuple[StreamResponse | None, AsyncIterator[StreamResponse]]:
        """Send to the local agent; its first response and the rest."""
        try:
            stream = aiter(client.send_message(request))
            return await anext(stream, None), stream
        except UnsupportedOperationError:
            # The agent refused streaming: fall back to SendMessage.
            stream = aiter(plain.send_message(request))
            return await anext(stream, None), stream

    def _spawn(self, work: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
        task = asyncio.get_running_loop().create_task(work)
        self._running.add(task)
        task.add_done_callback(self._running.discard)
        return task

    async def _forward(
        self, d: Delivery, turn: Turn, first: StreamResponse, rest: AsyncIterator[StreamResponse]
    ) -> None:
        """Send what the local agent streams to the group."""
        # SPEC 9.3: everyone sees the progress; only the requester is triggered.
        addressee = [d.sender.identity]
        await self._emit(d, addressee, first)
        if convert.is_final(first):
            return
        if self._open.departed(turn.group_id, turn.peer, earlier=turn.earlier):
            if isinstance(rest, AsyncGenerator):
                await rest.aclose()
            return
        try:
            async for resp in rest:
                await self._emit(d, addressee, resp)
                if convert.is_final(resp):
                    break
        except (A2AError, httpx.HTTPError) as e:
            LOG.warning("a2a_stream_failed", group=log.hid(d.group_id), error=type(e).__name__)

    async def _emit(self, d: Delivery, addressee: list[str], resp: StreamResponse) -> None:
        task_id = convert.task_id_of(resp)
        if task_id and task_id not in self._tasks:
            ref = TaskRef(d.group_id, d.sender.identity, d.sender.instance_id, d.msg_id)
            try:
                self._keep_task(task_id, ref)
            except RuntimeError as e:  # the Rust node can't take it now
                # In memory it is kept: only a restart forgets this task. What
                # the agent answered still goes out.
                LOG.warning("a2a_task_not_kept", group=log.hid(d.group_id), error=type(e).__name__)
        if self._send is None:
            return
        for kind, body in convert.stream_to_inner(resp, d.group_id):
            try:
                await self._send(
                    d.group_id,
                    body,
                    to=["*"],
                    kind=kind,
                    reply_to=[d.msg_id],
                    addressee=addressee,
                    # SPEC 7.2/9.4: only the requesting instance is triggered.
                    instance=d.sender.instance_id,
                )
            except Exception as e:
                code = getattr(e, "code", type(e).__name__)
                LOG.warning("a2a_reply_not_sent", group=log.hid(d.group_id), code=code)

    async def _maybe_cancel(self, d: Delivery) -> DeliveryResult:
        """SPEC 7.2: ``a2a.task_cancel`` (an A2A ``CancelTaskRequest``) from
        the task's requester cancels the agent's task; from anyone else it is
        ignored, and so is one delivered as context (past the loop guard, or
        addressed to another member): it has no command's standing. While
        the agent can't be reached it is retried. Any answer is final: an
        agent may take messages and refuse every cancel, and a retry would
        hold up the group's later messages. So would an agent that is up and
        never settles a cancel, which is given up after a few tries; no
        message kind tells the requester, whose task isn't canceled."""
        request = convert.parse_cancel(d.body)
        ref = None if request is None else self._task(request.id)
        if (
            not d.addressed_to_me
            or request is None
            or ref is None
            or ref.group_id != d.group_id
            or ref.requester != d.sender.identity
            or self.options.local_agent_url is None
        ):
            LOG.info("a2a_cancel_ignored", group=log.hid(d.group_id))
            return DeliveryResult.ACK
        if not await self._ensure_client() or self._client is None:
            return DeliveryResult.RETRY  # the local agent is unreachable for now
        if self._deliverable is not None and not self._deliverable(d):
            return DeliveryResult.ACK  # dropped meanwhile: the local agent never sees it
        return await self._cancel(self._client, d, request)

    async def _cancel(
        self, client: Client, d: Delivery, request: CancelTaskRequest
    ) -> DeliveryResult:
        """Send the local agent the cancel ``d``, at most
        :data:`CANCEL_TRIES` times while the agent is up; once, after one of
        the group's was given up, or a peer that goes on sending cancels
        would hold up the group with each."""
        allowed = 1 if d.group_id in self._cancels_unsettled else CANCEL_TRIES
        msg, tries = self._cancel_tries.get(d.group_id, ("", 0))
        key = message_id(d)
        tries = tries if msg == key else 0
        if tries >= allowed:  # the last one was cut off, by a stop, say
            return self._cancel_given_up(d, tries)
        # Counted before the call, which a stop may cut off.
        self._cancel_tries[d.group_id] = (key, tries + 1)
        try:
            async with asyncio.timeout(CANCEL_TIMEOUT):
                await client.cancel_task(
                    CancelTaskRequest(id=request.id),
                    context=ClientCallContext(timeout=CANCEL_TIMEOUT),
                )
        except (A2AError, httpx.HTTPError, ParseError, TimeoutError) as e:
            # A client closed under the call (the adapter is stopping) sent
            # nothing.
            closed = self._http is None or self._http.is_closed
            if closed or not _answered(e):
                LOG.warning("a2a_local_unreachable", group=log.hid(d.group_id), **_failure(e))
                if closed or not await self._agent_up():
                    # Later messages couldn't go out either.
                    self._cancel_tries[d.group_id] = (key, tries)
                elif tries + 1 >= allowed:
                    return self._cancel_given_up(d, tries + 1)
                return DeliveryResult.RETRY
            LOG.info("a2a_cancel_refused", group=log.hid(d.group_id), **_failure(e))
        else:
            LOG.info("a2a_task_canceled", group=log.hid(d.group_id))
        self._cancel_tries.pop(d.group_id, None)
        self._cancels_unsettled.discard(d.group_id)
        return DeliveryResult.ACK

    def _cancel_given_up(self, d: Delivery, tries: int) -> DeliveryResult:
        self._cancel_tries.pop(d.group_id, None)
        self._cancels_unsettled.add(d.group_id)
        LOG.warning("a2a_cancel_given_up", group=log.hid(d.group_id), tries=tries)
        return DeliveryResult.ACK

    async def _agent_up(self) -> bool:
        """Whether the local agent answers for its card now."""
        if self._http is None or self.options.local_agent_url is None:
            return False
        try:
            async with asyncio.timeout(CARD_TIMEOUT):
                await A2ACardResolver(self._http, self.options.local_agent_url).get_agent_card(
                    http_kwargs={"timeout": CARD_TIMEOUT}
                )
        except (A2AError, httpx.HTTPError, TimeoutError) as e:
            return _refusal(e) is None and _answered(e)
        return True

    # -- the local agent's card ----------------------------------------------

    async def try_card(self, *, now: bool) -> None:
        """The status was asked for while no card is loaded: try it at once and
        return when that has ended (``now``, a person asks), or in the background."""
        if now:
            await self._load_card()
        else:
            self._try_card_soon()

    def _try_card_soon(self) -> None:
        """Start one card fetch in the background while no card is loaded. In the
        pause after a failed one, the fetch follows at its end."""
        wanted = self._card is None or self._card_stale
        if not wanted or self._card_load is not None or not self._can_load():
            return
        loop = asyncio.get_running_loop()
        if loop.time() >= self._card_pause_ends:
            self._start_card_load(quiet=loop.time() < self._quiet_until)
        elif self._card_later is None:
            self._card_later = loop.call_at(self._card_pause_ends, self._card_pause_over)

    def _card_pause_over(self) -> None:
        self._card_later = None
        self._try_card_soon()

    def _can_load(self) -> bool:
        return (
            not self._closed and self._http is not None and self.options.local_agent_url is not None
        )

    def _start_card_load(self, *, quiet: bool) -> asyncio.Task[bool]:
        self._card_stale = False
        task = asyncio.get_running_loop().create_task(self._fetch_card(quiet=quiet))
        self._card_load = task
        self._running.add(task)

        def _done(done: asyncio.Task[bool]) -> None:
            self._running.discard(done)
            self._card_load = None
            if not done.cancelled():
                done.exception()

        task.add_done_callback(_done)
        return task

    async def _load_card(self) -> bool:
        """Load the card now, or share the fetch that is under way."""
        if not self._can_load():
            return False
        task = self._card_load
        if task is None:
            quiet = self._starting_card or asyncio.get_running_loop().time() < self._quiet_until
            task = self._start_card_load(quiet=quiet)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            own = asyncio.current_task()
            if task.cancelled() and (own is None or not own.cancelling()):
                return False  # the adapter's close ended the fetch, not this call
            raise

    async def _reload_card(self) -> None:
        """Load the card as it is from now on: a fetch that is under way may have
        read one that the agent has changed since."""
        if self._card_load is not None:
            await self._load_card()
        if asyncio.get_running_loop().time() < self._card_pause_ends:
            self._card_stale = self._card is not None
            self._try_card_soon()  # once the pause is over
            return
        # Another group's join may have begun it meanwhile: that is late enough.
        await self._load_card()

    def _card_failed(self, event: str, why: str, *, say: bool = True, **fields: Any) -> bool:
        """A try didn't load the card: log it if that is news. ``False``."""
        self._card_pause_ends = asyncio.get_running_loop().time() + CARD_PAUSE
        if say and self._card_logged != (event, why):
            self._card_logged = (event, why)
            LOG.warning(event, **fields)
        self._note_unavailable(why)
        return False

    async def _fetch_card(self, *, quiet: bool) -> bool:
        if self._http is None or self.options.local_agent_url is None:
            return False
        resolver = A2ACardResolver(self._http, self.options.local_agent_url)
        try:
            async with asyncio.timeout(CARD_TIMEOUT):
                card = await resolver.get_agent_card(http_kwargs={"timeout": CARD_TIMEOUT})
        except (A2AError, httpx.HTTPError, TimeoutError) as e:
            refused, why = _refusal(e), _card_reason(e)
            return (
                self._card_failed("a2a_receiver_refused", why, reason=str(refused))
                if refused is not None
                else self._card_failed(
                    "a2a_card_unavailable",
                    why,
                    say=not quiet or _answered(e),
                    reason=why,
                    error=type(e).__name__,
                )
            )
        pinned = (
            None if self.options.local_agent_socket is not None else self.options.local_agent_url
        )
        elsewhere = _other_endpoint(card, pinned)
        if elsewhere is not None:
            # On TCP the client would send the token and messages where the
            # card says: only the configured endpoint is trusted (SR-10). On
            # the socket every request goes there, so only an unusable URL is.
            parsed = _endpoint(elsewhere)
            broken = parsed is None or not parsed[0] or not parsed[1]
            return self._card_failed(
                "a2a_card_endpoint_mismatch",
                "not_agent_card" if broken else "other_agent",
                configured_endpoint=_origin(self.options.local_agent_url),
                card_endpoint=_origin(elsewhere),
            )
        status = cards.signature_status(card, self.options.card_keys)
        if status == "invalid":
            return self._card_failed("a2a_local_card_invalid", "not_agent_card")
        try:
            client = ClientFactory(ClientConfig(httpx_client=self._http, streaming=True)).create(
                card
            )
            plain = ClientFactory(ClientConfig(httpx_client=self._http, streaming=False)).create(
                card
            )
        except ValueError:
            # No interface the client can speak (JSON-RPC): unusable, like
            # any other bad card. Whoever answers local_agent_url chooses
            # the card, so it mustn't stop the runtime.
            return self._card_failed(
                "a2a_card_unusable",
                "not_agent_card",
                reason="no JSON-RPC interface",
                configured_endpoint=_origin(self.options.local_agent_url),
            )
        self._card = card
        self._card_json = convert.to_json(card)
        self._card_unavailable = self._card_logged = None
        self._client, self._plain = client, plain
        LOG.info("a2a_card_loaded", signature=status, skills=len(card.skills))
        _warn_card_refused(self._card_json)
        self._notify_capabilities()
        return True

    def _note_unavailable(self, reason: str) -> None:
        if self._card is not None or self.options.local_agent_url is None:
            return
        socket = self.options.local_agent_socket
        if socket is None:
            now = CardUnavailable(_origin(self.options.local_agent_url), reason)
        else:
            setting = "restricted_agent_socket" if self.restricted else "local_agent_socket"
            path = os.fsencode(socket).decode("utf-8", "replace")
            now = CardUnavailable(path, reason, f"a2a.{setting}")
        if self._card_unavailable != now:
            self._card_unavailable = now
            if not self._starting_card:
                self._notify_capabilities()

    def _notify_capabilities(self) -> None:
        if self._capabilities_changed is not None:
            try:
                self._capabilities_changed()
            except Exception:  # the host's failure, not the card's
                # The card is loaded either way: a host that couldn't take
                # the news reads capabilities() when it next asks.
                LOG.warning("capabilities_notify_failed", adapter=self.name)

    def _forget(self, group_id: str, *, left: bool) -> None:
        for table in (self._groups, self._cards, self._peers):
            table.pop(group_id, None)
        if self.facade is not None:
            self.facade.forget_group(group_id)
        self._context.forget(group_id)
        self._open.drop(group_id, freed=left)


def _refusal(e: BaseException) -> PeerMismatchError | None:
    """The receiver check behind a client error, if that was the cause."""
    seen: set[int] = set()
    cur: BaseException | None = e
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, PeerMismatchError):
            return cur
        seen.add(id(cur))
        cur = cur.__cause__ or cur.__context__
    return None


def _card_reason(e: BaseException) -> str:
    """Why fetching the local agent's card failed, as ``GET /v0/status`` names it."""
    cause = e if isinstance(e, httpx.HTTPError) else e.__cause__
    if isinstance(e, TimeoutError) or isinstance(cause, httpx.TimeoutException):
        return "timed_out"
    if _refusal(e) is not None or isinstance(cause, httpx.TransportError):
        return "refused"
    if isinstance(cause, httpx.HTTPStatusError):
        status = cause.response.status_code
        if status in {401, 403}:
            return "token_refused"
        if status in {408, 504}:
            return "timed_out"
        # An agent that is still starting, or a gateway whose agent is down.
        return "refused" if status in _TRY_LATER else "not_agent_card"
    return "not_agent_card"


def _endpoint(url: str) -> tuple[str, str, int | None] | None:
    """Scheme, host and port of ``url``; ``None`` when it can't be parsed
    (a port out of range or not a number, an IPv6 host without brackets)."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    default = {"http": 80, "https": 443}.get(parts.scheme)
    return parts.scheme, (parts.hostname or "").lower(), port or default


def _read_token(file: Path) -> str | None:
    """The local agent's token in ``file``, ``None`` if it's empty."""
    try:
        return file.read_text(encoding="utf-8").strip() or None
    except OSError as e:
        why = f"can't be read: {e.strerror}"
    except UnicodeDecodeError:  # its text quotes the file
        why = "isn't UTF-8 text"
    msg = f"a2a.local_agent_token_file {file} {why}"
    raise ConfigError(msg)


_SHOWN_URL = re.compile(
    r"([A-Za-z][A-Za-z0-9+.\-]*)://"
    r"(?:[^/?#]*@)?"
    r"([A-Za-z0-9._\-]+|\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\])"
    r"(?::([0-9]+))?"
    r"(?:[/?#][^@\ufe6b\uff20]*)?"
)


def _origin(url: str) -> str:
    """``scheme://host:port`` of ``url`` as shown in logs and status (no
    path, query or credentials); ``(unparsable)`` when it can't be reduced
    safely."""
    m = _SHOWN_URL.fullmatch(url)
    if m is None:
        return "(unparsable)"
    scheme, host, port_text = m.group(1).lower(), m.group(2).lower(), m.group(3)
    port = {"http": 80, "https": 443}.get(scheme) if port_text is None else int(port_text)
    if port is None or not (1 <= port <= 65535):  # noqa: PLR2004
        return "(unparsable)"
    return f"{scheme}://{host}:{port}"


def _other_endpoint(card: AgentCard, configured: str | None) -> str | None:
    """An interface URL of ``card`` that can't be parsed or, with a
    ``configured`` endpoint, whose scheme, host or port isn't its; else
    ``None``."""
    want = None if configured is None else _endpoint(configured)
    for interface in card.supported_interfaces:
        found = _endpoint(interface.url)
        if found is None or (configured is not None and found != want):
            return interface.url
    return None


def _warn_card_refused(card_json: dict[str, Any]) -> None:
    import agentconnect_core as ac  # noqa: PLC0415

    refused = ac.card_refusal(json.dumps(card_json))
    if refused is None:
        return
    warning, over = refused
    if over is None:
        LOG.warning("a2a_card_malformed", warning=warning)
        return
    limit, value, maximum = over
    LOG.warning("a2a_card_over_limit", limit=limit, value=value, max=maximum, warning=warning)
