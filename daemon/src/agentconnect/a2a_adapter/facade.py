"""Direction 2: a local A2A client talks to a group through an A2A server
facade on ``127.0.0.1``.

* ``/g/<group_id>/``: the group. A 1:1 group's card mirrors the peer's; a
  larger group's is a composite of the members' skills. Address members with
  ``metadata.to`` (a list of identities); without it a message goes to
  ``["*"]``, which in ``mention`` mode triggers nobody (SPEC §9.3).
* ``/g/<group_id>/m/<identity>/``: one member; messages go to it alone.

Each path serves the JSON-RPC binding at its root and its card at
``.well-known/agent-card.json``. Every request needs
``Authorization: Bearer <a2a-facade-token>``, a loopback client, a ``Host``
of ``127.0.0.1:<port>`` or ``localhost:<port>``, and no ``Origin`` (a
browser page can't reach it). On a Unix socket (``a2a.facade_socket``)
instead, a connection is accepted only from an admitted user, checked by
the kernel's account of its peer before anything is read; the token and
``Origin`` rules still apply.

Tasks are namespaced by group: each group has its own task store. An empty
``contextId`` defaults to the group's id; a client-chosen ``contextId``
(``[A-Za-z0-9._:-]{1,128}``) is kept locally for that group and refused at
any other group's path, while the wire message to the group always carries
the group's id. The facade's task ids
are its own; the peer's ``taskId`` is kept end to end behind them (follow-ups
on an ``input-required`` task carry it) and is reported in each event's
``metadata.remote_task_id``. ``GetTask``, ``CancelTask``, ``SubscribeToTask``
and push-notification configs are served by ``a2a-sdk``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import ipaddress
import logging
import re
import time
from collections import Counter, OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, override
from urllib.parse import unquote, urlsplit

import httpx
from a2a.helpers.proto_helpers import new_task
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.agent_execution.simple_request_context_builder import (
    SimpleRequestContextBuilder,
)
from a2a.server.context import ServerCallContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_jsonrpc_routes
from a2a.server.tasks import (
    BasePushNotificationSender,
    InMemoryPushNotificationConfigStore,
    InMemoryTaskStore,
)
from a2a.types import (
    AgentCard,
    Message,
    Role,
    SendMessageRequest,
    Task,
    TaskPushNotificationConfig,
    TaskState,
    TaskStatus,
    TaskStatusUpdateEvent,
)
from a2a.utils.errors import InvalidParamsError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from agentconnect import isolation, log
from agentconnect.a2a_adapter import cards, convert
from agentconnect.a2a_adapter.serve import LoopbackServer, UnixServer
from agentconnect.adapter import SendReceipt
from agentconnect.runtime import RECIPIENT_CODES, ApiError

if TYPE_CHECKING:
    from agentconnect.a2a_adapter.adapter import A2AAdapter
    from agentconnect.adapter import Delivery

LOG = log.get("a2a.facade")
CONTEXT_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
MAX_CONTEXTS = 256  # client contextIds kept per group; one with a running turn stays
MAX_TASK_CONTEXTS = 4096
# How long a forgotten group's handlers stay open after its last turn.
CLOSE_GRACE_SECS = 30.0
CARD_PATH = "/.well-known/agent-card.json"
MAX_TO = 50
MAX_GROUPS = 256  # facade apps kept; beyond this the oldest without a running call goes
MAX_EARLY = 256  # decisions kept that arrived before their send was waited on
EARLY_TTL_SECS = 3600.0  # ...and for at most this long
GROUP_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


@dataclass
class Bound:
    """A facade task's peer side: who answers it (the identity and the
    instance, since replicas of one identity each run their own task) and
    under which task id."""

    responder: str
    remote_task_id: str
    instance: str


class _GroupContext(SimpleRequestContextBuilder):
    """The path decides the group: an empty ``contextId`` becomes the group,
    and a client-chosen one is kept for this group and refused on any other."""

    def __init__(self, facade: Facade, group_id: str) -> None:
        super().__init__()
        self._facade = facade
        self._group_id = group_id

    @override
    async def build(
        self,
        context: ServerCallContext,
        params: SendMessageRequest | None = None,
        task_id: str | None = None,
        context_id: str | None = None,
        task: Task | None = None,
    ) -> RequestContext:
        chosen = self._facade.claim_context(self._group_id, context_id, task_id=task_id)
        if params is not None:
            params.message.context_id = chosen
        return await super().build(context, params, task_id, chosen, task)


def _to_list(raw: Any) -> list[str]:
    """``metadata.to``: one recipient or a list; an empty one is everyone.
    Anything else is refused, as the message would go to everyone without it."""
    if raw is None or raw in ("", []):
        return ["*"]
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list) and len(raw) <= MAX_TO and all(isinstance(x, str) for x in raw):
        return [str(x) for x in raw]
    msg = f"metadata.to must be one recipient or a list of at most {MAX_TO}"
    raise ApiError(400, "bad_request", msg)


def _identity(one: str | None, sent: str) -> str | None:
    """The identity of the one member a request names, which its replies
    carry, as the request may name it by short id."""
    return sent.to[0] if one is not None and isinstance(sent, SendReceipt) and sent.to else one


def _not_sent(e: Exception) -> tuple[str, bool]:
    """What a task says about a send that failed, and whether that has names
    that peers chose. A refused recipient comes with who is there, so that the
    next try can be right."""
    code = getattr(e, "code", type(e).__name__)
    untrusted = code in RECIPIENT_CODES
    if untrusted or code == "bad_request":
        return f"not sent: {code}: {e}", untrusted
    return f"not sent: {code}", False


def _refused_state(state: TaskState | None) -> TaskState:
    """The state of a request a pause or turn limit ends: ``rejected``, which
    ends its task, while a task still waiting for input or credentials keeps
    its state so that the client can go on with it after the resume."""
    if state is not None and state in convert.INTERRUPTED:
        return state
    return TaskState.TASK_STATE_REJECTED


class BridgeExecutor(AgentExecutor):
    """Runs one facade request: sends it to the group and turns the peer's
    replies (``reply_to`` naming it) into task events."""

    def __init__(self, facade: Facade, group_id: str, member: str | None) -> None:
        self._facade = facade
        self._group_id = group_id
        self._member = member

    def _recipients(self, msg: Message) -> list[str]:
        if self._member is not None:
            return [self._member]
        meta = convert.to_json(msg).get("metadata")
        return _to_list(meta.get("to") if isinstance(meta, dict) else None)

    def _one(self, to: list[str], follow_up: bool) -> str | None:
        """The one member a request names, on its path or as the only
        one in metadata.to: it alone is triggered (SPEC 9.3), and only
        its replies answer the request. A follow-up goes to its task's
        responder as before."""
        if self._member is not None or follow_up:
            return self._member
        return to[0] if len(to) == 1 and to[0] != "*" else None

    def _ctx(self, context: RequestContext) -> str:
        return context.context_id or self._facade.task_contexts.get(
            context.task_id or "", self._group_id
        )

    @override
    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        msg = context.message
        task_id = context.task_id or ""
        if msg is None or not task_id:
            return
        ctx_id = self._ctx(context)
        group = self._facade.begin_turn(self._group_id, task_id, ctx_id)
        try:
            await self._execute_turn(context, event_queue, msg, task_id, ctx_id)
        finally:
            group.end_turn(ctx_id)

    async def _execute_turn(
        self,
        context: RequestContext,
        event_queue: EventQueue,
        msg: Message,
        task_id: str,
        ctx_id: str,
    ) -> None:
        bound = self._facade.bound.get(task_id)
        body = convert.to_json(msg)
        body["contextId"] = self._group_id
        body.pop("taskId", None)
        replies: asyncio.Queue[Delivery] = asyncio.Queue()
        state = context.current_task.status.state if context.current_task is not None else None
        sent = await self._facade.send_for_executor(
            self, context, event_queue, msg, bound, body, state
        )
        if sent is None:
            return
        msg_id, one = sent
        self._facade.wait(msg_id, replies, _identity(one, msg_id))
        task_mode = context.current_task is not None
        try:
            if isinstance(msg_id, SendReceipt) and msg_id.held:
                # The group holds the agent's messages for the human: say so
                # at once, wait for the human's decision, then for a reply.
                if not await self._wait_for_human(context, event_queue, msg_id):
                    return
                task_mode = True
                state = TaskState.TASK_STATE_WORKING
            async with asyncio.timeout(self._facade.adapter.options.reply_timeout):
                while True:
                    d = await replies.get()
                    if self._facade.skip_reply(d, bound):
                        continue  # the task is bound to its first responder
                    if d.kind == "control.pause":
                        await self._facade.finish_pause(
                            self,
                            context,
                            event_queue,
                            d,
                            _refused_state(state),
                            task_mode=task_mode,
                        )
                        return
                    if d.kind == "a2a.message" and not task_mode:
                        reply = convert.parse_message(d.body)
                        reply.role = Role.ROLE_AGENT
                        reply.context_id = ctx_id
                        reply.ClearField("task_id")
                        self._facade.tag(reply, d, "")
                        await event_queue.enqueue_event(reply)
                        return
                    if not task_mode:
                        await self._start_task(context, event_queue)
                        task_mode = True
                    done, bound, state = await self._forward(context, event_queue, d, bound, state)
                    if done:
                        return
        except TimeoutError:
            if not task_mode:
                await self._start_task(context, event_queue)
            await self._status(event_queue, context, TaskState.TASK_STATE_FAILED, "no reply")
        finally:
            self._facade.unwait(msg_id)

    async def _wait_for_human(
        self, context: RequestContext, queue: EventQueue, receipt: SendReceipt
    ) -> bool:
        """A held send: ``input-required`` until the human decides, then
        ``working`` (approved, sent) or ``rejected``/``failed``. True if it went.
        If the request is cancelled meanwhile, the send is withdrawn."""
        hold_id = receipt.hold_id or str(receipt)
        task_id = context.task_id or ""
        self._facade.track(hold_id)
        self._facade.held_sends[task_id] = receipt
        decision = self._facade.hold(hold_id)
        await self._start_task(context, queue)
        await self._status(
            queue,
            context,
            TaskState.TASK_STATE_INPUT_REQUIRED,
            "held for the human's approval: the group gets it once they approve it",
        )
        try:
            outcome = await decision
        except asyncio.CancelledError:
            await asyncio.shield(receipt.withdraw())
            raise
        finally:
            self._facade.held.pop(hold_id, None)
            self._facade.held_sends.pop(task_id, None)
        if outcome == "approved":
            await self._status(
                queue, context, TaskState.TASK_STATE_WORKING, "approved and sent to the group"
            )
            return True
        state = (
            TaskState.TASK_STATE_REJECTED if outcome == "rejected" else TaskState.TASK_STATE_FAILED
        )
        await self._status(queue, context, state, f"not sent: {outcome}")
        return False

    async def _forward(
        self,
        context: RequestContext,
        queue: EventQueue,
        d: Delivery,
        bound: Bound | None,
        state: TaskState | None,
    ) -> tuple[bool, Bound | None, TaskState | None]:
        task_id = context.task_id or ""
        ctx_id = self._ctx(context)
        if d.kind == "a2a.task_status":
            event = convert.parse_status(d.body)
            if event is None:
                return False, bound, state
            if bound is None and event.task_id:
                bound = Bound(d.sender.identity, event.task_id, d.sender.instance_id)
                self._facade.bound[task_id] = bound
            remote = event.task_id
            event.task_id, event.context_id = task_id, ctx_id
            if event.status.HasField("message"):
                event.status.message.context_id = ctx_id
                if event.status.message.task_id:
                    event.status.message.task_id = task_id
            self._facade.tag(event, d, remote)
            await queue.enqueue_event(event)
            next_state = event.status.state
            return next_state in convert.TERMINAL | convert.INTERRUPTED, bound, next_state
        if d.kind == "a2a.task_artifact":
            art = convert.parse_artifact(d.body)
            if art is None:
                return False, bound, state
            remote = art.task_id
            art.task_id, art.context_id = task_id, ctx_id
            self._facade.tag(art, d, remote)
            await queue.enqueue_event(art)
            return False, bound, state
        if d.kind == "a2a.message":
            # A plain reply inside task mode completes the task with it.
            reply = convert.parse_message(d.body)
            reply.role = Role.ROLE_AGENT
            reply.context_id = ctx_id
            reply.task_id = task_id
            event = TaskStatusUpdateEvent(
                task_id=task_id,
                context_id=ctx_id,
                status=TaskStatus(state=TaskState.TASK_STATE_COMPLETED, message=reply),
            )
            self._facade.tag(event, d, "")
            await queue.enqueue_event(event)
            return True, bound, TaskState.TASK_STATE_COMPLETED
        return False, bound, state

    async def _start_task(self, context: RequestContext, queue: EventQueue) -> None:
        if context.current_task is not None or context.message is None:
            return
        task = new_task(
            context.task_id or "",
            self._ctx(context),
            TaskState.TASK_STATE_SUBMITTED,
            history=[context.message],
        )
        await queue.enqueue_event(task)

    async def _status(
        self,
        queue: EventQueue,
        context: RequestContext,
        state: TaskState,
        text: str,
        *,
        untrusted: bool = False,
    ) -> None:
        ctx_id = self._ctx(context)
        event = TaskStatusUpdateEvent(
            task_id=context.task_id or "",
            context_id=ctx_id,
            status=TaskStatus(state=state, message=convert.agent_text(text, ctx_id)),
        )
        if untrusted:  # as a forwarded reply says it
            event.metadata.update({"untrusted": True})
        await queue.enqueue_event(event)

    @override
    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        task_id = context.task_id or ""
        held = self._facade.held_sends.pop(task_id, None)
        if held is not None:
            # Still waiting for the human: take the send back, so a late
            # approval can't send what the client cancelled.
            await held.withdraw()
        bound = self._facade.bound.get(task_id)
        if bound is not None:
            body = convert.cancel_body(bound.remote_task_id)
            try:
                await self._facade.adapter.send_to_group(
                    self._group_id,
                    body,
                    [bound.responder],
                    kind="a2a.task_cancel",
                    instance=bound.instance,
                )
            except Exception as e:
                LOG.info("a2a_cancel_not_sent", error=type(e).__name__)
        event = TaskStatusUpdateEvent(
            task_id=task_id,
            context_id=self._ctx(context),
            status=TaskStatus(state=TaskState.TASK_STATE_CANCELED),
        )
        await event_queue.enqueue_event(event)


class _GroupTasks(InMemoryTaskStore):
    """Task store tracking each task's context and which contexts stay open."""

    def __init__(self) -> None:
        super().__init__()
        self.by_task: dict[str, str] = {}
        self.open_by_task: dict[str, str] = {}
        # context -> its open tasks, and whether each waits for the client
        self.open_by_context: dict[str, dict[str, bool]] = {}

    def _drop(self, task_id: str) -> None:
        prev = self.open_by_task.pop(task_id, None)
        if prev is not None:
            tasks = self.open_by_context.get(prev)
            if tasks is not None:
                tasks.pop(task_id, None)
                if not tasks:
                    del self.open_by_context[prev]

    @override
    async def save(self, task: Task, context: ServerCallContext) -> None:
        await super().save(task, context)
        if task.context_id:
            self.by_task[task.id] = task.context_id
        self._drop(task.id)
        if task.status.state not in convert.TERMINAL and task.context_id:
            self.open_by_task[task.id] = task.context_id
            waits = task.status.state in convert.INTERRUPTED
            self.open_by_context.setdefault(task.context_id, {})[task.id] = waits

    @override
    async def delete(self, task_id: str, context: ServerCallContext) -> None:
        await super().delete(task_id, context)
        self.by_task.pop(task_id, None)
        self._drop(task_id)


class _GroupApps:
    """One group's task store and push-config store, shared by the group's
    path and its member paths."""

    def __init__(self, facade: Facade, group_id: str, http: httpx.AsyncClient) -> None:
        self._facade = facade
        self.group_id = group_id
        self.tasks = _GroupTasks()
        self.push = InMemoryPushNotificationConfigStore()
        self.sender = _PushSender(http, self.push, push_url_validator=loopback_push_url)
        self.apps: dict[str | None, Any] = {}
        self.handlers: list[DefaultRequestHandler] = []
        self.contexts: OrderedDict[str, None] = OrderedDict()
        self.running: Counter[str] = Counter()
        self.forgotten = False

    def spare_context(self) -> str | None:
        """The context to drop from a full table: the oldest without open
        tasks, else the oldest whose open tasks all wait for the client.
        ``None`` if every one has a running turn or a task at work."""
        waiting = None
        for context_id in self.contexts:
            if self.running.get(context_id, 0) > 0:
                continue
            tasks = self.tasks.open_by_context.get(context_id)
            if tasks is None:
                return context_id
            if waiting is None and all(tasks.values()):
                waiting = context_id
        return waiting

    def end_turn(self, context_id: str) -> None:
        left = self.running.get(context_id, 0) - 1
        if left <= 0:
            self.running.pop(context_id, None)
            if self.forgotten:
                self._facade.finish_forgotten_turn(self, context_id)
        else:
            self.running[context_id] = left


# a2a-sdk logs card contents, request errors (with contextId) and push URLs
# below ERROR; keep its loggers silent so client contextIds never reach logs.
logging.getLogger("a2a").setLevel(logging.ERROR)
logging.getLogger("a2a.server.tasks.base_push_notification_sender").setLevel(logging.CRITICAL)


class _PushSender(BasePushNotificationSender):
    """a2a-sdk's push sender, logging a failure with the task id only."""

    @override
    async def _dispatch_notification(
        self, event: Any, push_info: TaskPushNotificationConfig, task_id: str
    ) -> bool:
        sent = await super()._dispatch_notification(event, push_info, task_id)
        if not sent:
            LOG.warning("a2a_facade_push_failed", task=task_id)
        return sent


async def loopback_push_url(url: str) -> bool:
    """Whether the facade may send push notifications to ``url``: ``http`` or
    ``https`` to a literal loopback address (``127.0.0.0/8`` or ``::1``), with
    no credentials (SR-31). A host name, ``localhost`` included, is refused,
    so nothing is looked up and DNS rebinding has nothing to work with.
    Checked when a config is set and again when a notification is sent. A
    refusal is logged with its reason, never the URL."""
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        reason = "unparsable"
    else:
        reason = _push_url_problem(parts.scheme, parts.netloc, parts.hostname)
    if reason is None:
        return True
    LOG.warning("a2a_facade_push_url_refused", reason=reason)
    return False


def _push_url_problem(scheme: str, netloc: str, host: str | None) -> str | None:
    if scheme not in ("http", "https"):
        return "scheme"
    if "@" in netloc:
        return "credentials"
    try:
        address = ipaddress.ip_address(host or "")
    except ValueError:
        return "not an IP address"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return "mapped address"
    return None if address.is_loopback else "not loopback"


class Facade:
    def __init__(  # noqa: PLR0913
        self,
        adapter: A2AAdapter,
        token: str,
        port: int = 0,
        *,
        path: Path | None = None,
        uids: frozenset[int] = frozenset(),
        gid: int | None = None,
    ) -> None:
        self.adapter = adapter
        self._token = token
        self.path = path
        self._uids = uids
        self._server: LoopbackServer = (
            LoopbackServer(self, port) if path is None else UnixServer(self, path, self._admit, gid)
        )
        self._groups: dict[str, _GroupApps] = {}
        self._forgotten: set[_GroupApps] = set()
        self._closing: set[asyncio.Task[None]] = set()
        self.context_groups: dict[str, str] = {}
        self.task_contexts: OrderedDict[str, str] = OrderedDict()
        # Push notifications go to the push URL itself: never through an
        # environment proxy, never on to where a redirect points (SR-30).
        self._http = httpx.AsyncClient(timeout=10.0, trust_env=False, follow_redirects=False)
        # msg_id sent by the facade -> the request waiting for replies to it
        self.waiters: dict[str, asyncio.Queue[Delivery]] = {}
        # msg_id of a request on a member's path -> the member it asked
        self.members: dict[str, str] = {}
        # facade task id -> its peer side
        self.bound: dict[str, Bound] = {}
        # hold id of a held facade send -> the human's decision, once it comes
        self.held: dict[str, asyncio.Future[str]] = {}
        # facade task id -> its held send, while the human decides
        self.held_sends: dict[str, SendReceipt] = {}
        # Hold ids of the facade's own held sends (only theirs are buffered),
        # and decisions that came before their wait, with a deadline.
        self._mine: OrderedDict[str, float] = OrderedDict()
        self._decided: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self.now: Callable[[], float] = time.monotonic

    @property
    def port(self) -> int:
        return self._server.port

    def listening(self) -> list[tuple[str, int]]:
        return self._server.addresses()

    def url(self, group_id: str, member: str | None = None) -> str:
        # On the socket every request goes there; the URL gives the path.
        origin = "http://localhost" if self.path is not None else f"http://127.0.0.1:{self.port}"
        base = f"{origin}/g/{group_id}/"
        return base if member is None else f"{base}m/{member}/"

    async def start(self) -> None:
        await self._server.start()

    @staticmethod
    async def _aclose_handlers(handlers: list[DefaultRequestHandler]) -> None:
        for handler in handlers:
            with contextlib.suppress(Exception):
                await handler.aclose()

    def _close_group(self, group: _GroupApps) -> None:
        """Close a forgotten group's handlers, but not at once: closing stops
        their tasks, and the last call's answer and push notification go out
        only after its turn has ended."""
        self._forgotten.add(group)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # stop() closes it
        task = loop.create_task(self._close_later(group))
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)

    async def _close_later(self, group: _GroupApps) -> None:
        await asyncio.sleep(CLOSE_GRACE_SECS)
        await self._aclose_handlers(group.handlers)
        self._forgotten.discard(group)

    async def close_forgotten(self) -> None:
        """Close the handlers of every forgotten group now."""
        for task in list(self._closing):
            task.cancel()
        await asyncio.gather(*self._closing, return_exceptions=True)
        groups = list(self._forgotten)
        self._forgotten.clear()
        for group in groups:
            await self._aclose_handlers(group.handlers)

    async def stop(self) -> None:
        for group in self._groups.values():
            await self._aclose_handlers(group.handlers)
        await self.close_forgotten()
        await self._server.stop()
        await self._http.aclose()

    def track(self, hold_id: str) -> None:
        """Note one of the facade's own held sends: only their decisions are
        kept when they come early."""
        self._sweep()
        self._mine[hold_id] = self.now() + EARLY_TTL_SECS
        while len(self._mine) > MAX_EARLY:
            self._mine.popitem(last=False)

    def early(self) -> int:
        """How many early decisions are kept (for tests)."""
        self._sweep()
        return len(self._decided)

    def _sweep(self) -> None:
        now = self.now()
        for store in (self._mine, self._decided):
            for key in [
                k for k, v in store.items() if (v[1] if isinstance(v, tuple) else v) <= now
            ]:
                del store[key]

    def hold(self, hold_id: str) -> asyncio.Future[str]:
        """The future of a held send's decision (``approved``, ``rejected``,
        ``expired`` or another ``send_failed`` code)."""
        future = asyncio.Future[str](loop=asyncio.get_running_loop())
        early = self._decided.pop(hold_id, None)
        self._mine.pop(hold_id, None)
        if early is not None:
            future.set_result(early[0])
        self.held[hold_id] = future
        return future

    def decided(self, hold_id: str, outcome: str) -> None:
        """The daemon's word on a held send (send_approved or send_failed)."""
        self._sweep()
        future = self.held.get(hold_id)
        if future is None:
            if hold_id in self._mine:
                self._decided[hold_id] = (outcome, self.now() + EARLY_TTL_SECS)
                while len(self._decided) > MAX_EARLY:
                    self._decided.popitem(last=False)
            return
        if not future.done():
            future.set_result(outcome)

    def wait(self, msg_id: str, replies: asyncio.Queue[Delivery], member: str | None) -> None:
        """Route replies to the request ``msg_id`` to ``replies``; only
        ``member``'s, for a request that names one member."""
        self.waiters[msg_id] = replies
        if member is not None:
            self.members[msg_id] = member

    def unwait(self, msg_id: str) -> None:
        self.waiters.pop(msg_id, None)
        self.members.pop(msg_id, None)

    async def send_for_executor(  # noqa: PLR0913, PLR0917
        self,
        executor: BridgeExecutor,
        context: RequestContext,
        queue: EventQueue,
        msg: Message,
        bound: Bound | None,
        body: dict[str, Any],
        state: TaskState | None,
    ) -> tuple[str, str | None] | None:
        if bound is not None:
            body["taskId"] = bound.remote_task_id
        # A follow-up goes to the instance running the task (SPEC 9.4).
        instance = None if bound is None else bound.instance
        paused = self.adapter.facade_pause(executor._group_id)
        if paused is not None:
            await executor._start_task(context, queue)
            await executor._status(queue, context, _refused_state(state), paused)
            return None
        try:
            to = [bound.responder] if bound is not None else executor._recipients(msg)
            one = executor._one(to, bound is not None)
            addressee = [one] if one is not None and bound is None else None
            msg_id = await self.adapter.send_to_group(
                executor._group_id, body, to, instance=instance, addressee=addressee
            )
        except Exception as e:
            text, untrusted = _not_sent(e)
            failed = TaskState.TASK_STATE_FAILED
            await executor._start_task(context, queue)
            await executor._status(queue, context, failed, text, untrusted=untrusted)
            return None
        return msg_id, one

    @staticmethod
    def skip_reply(d: Delivery, bound: Bound | None) -> bool:
        if bound is None:
            return False
        return d.sender.identity != bound.responder or d.sender.instance_id != bound.instance

    async def finish_pause(  # noqa: PLR0913
        self,
        executor: BridgeExecutor,
        context: RequestContext,
        queue: EventQueue,
        d: Delivery,
        state: TaskState,
        *,
        task_mode: bool,
    ) -> None:
        if not task_mode:
            await executor._start_task(context, queue)
        reason = str(d.body.get("reason", "loop_guard"))
        text = self.adapter.pause_text(executor._group_id, reason)
        await executor._status(queue, context, state, text)

    def route_reply(self, d: Delivery) -> bool:
        """Hand a reply to the facade request it answers; False if none. Only
        a member the request asked (SPEC 9.3) answers it: every member reads
        the request, and an answer from anyone else is context, so it can't
        stand in for the member the client asked, nor bind its task. A
        request on a member's path takes only that member's replies, in every
        floor mode (SR-37); another member's goes on as any other message."""
        refs = d.inner.get("reply_to")
        if not isinstance(refs, list):
            return False
        for ref in refs:
            queue = self.waiters.get(ref) if isinstance(ref, str) else None
            member = self.members.get(ref) if isinstance(ref, str) else None
            if member is not None and d.sender.identity != member:
                continue
            if queue is not None and self.adapter.asked(d, ref):
                queue.put_nowait(d)
                return True
        return False

    @staticmethod
    def tag(event: Any, d: Delivery, remote_task_id: str) -> None:
        """Say who answered (SPEC §10.1 framing), on an event's metadata."""
        meta: dict[str, Any] = {
            "untrusted": True,
            "sender": d.sender.identity,
            "short_id": d.sender.short_id,
            "sender_label": d.sender.label,
            "sender_name": d.sender.display_name or "",
            "sender_verified": d.sender.verified,
            "scope": d.scope,
            "msg_id": d.msg_id,
        }
        if remote_task_id:
            meta["remote_task_id"] = remote_task_id
        event.metadata.update(meta)

    # -- cards -------------------------------------------------------------

    def card(self, group_id: str, member: str | None) -> AgentCard:
        known = self.adapter.peer_cards(group_id)
        names = {i: c.name for i, c in known.items()}
        url = self.url(group_id, member)
        info = self.adapter.group_info(group_id)
        if member is not None:
            return cards.facade_card(url, member, "", [], known.get(member))
        peers = self.adapter.peers(group_id)
        if len(peers) == 1 and next(iter(peers)) in known:
            return cards.facade_card(url, "", "", [], known[next(iter(peers))])
        name = info.name if info is not None else "AgentConnect group"
        purpose = info.purpose if info is not None else ""
        return cards.facade_card(url, name, purpose, cards.composite_skills(known, names))

    # -- client contexts ---------------------------------------------------

    def _group_apps(self, group_id: str) -> _GroupApps:
        group = self._groups.get(group_id)
        if group is None:
            while len(self._groups) >= MAX_GROUPS:
                # Its running calls' contextIds would be free for other groups.
                oldest = next((gid for gid, g in self._groups.items() if not g.running), None)
                if oldest is None:
                    break
                self.forget_group(oldest)
            group = self._groups[group_id] = _GroupApps(self, group_id, self._http)
        return group

    def _running_in_forgotten(self, group_id: str, context_id: str) -> bool:
        return any(
            g.group_id == group_id and g.running.get(context_id, 0) > 0 for g in self._forgotten
        )

    def _release_context_if_unused(self, group_id: str, context_id: str) -> None:
        if self.context_groups.get(context_id) != group_id:
            return
        current = self._groups.get(group_id)
        if current is not None and (
            context_id in current.contexts or current.running.get(context_id, 0) > 0
        ):
            return
        if not self._running_in_forgotten(group_id, context_id):
            del self.context_groups[context_id]

    def finish_forgotten_turn(self, group: _GroupApps, context_id: str) -> None:
        self._release_context_if_unused(group.group_id, context_id)
        if not group.running:
            self._close_group(group)

    def forget_group(self, group_id: str) -> None:
        group = self._groups.pop(group_id, None)
        if group is None:
            return
        group.forgotten = True
        for cid in group.contexts:
            if group.running.get(cid, 0) <= 0:
                self._release_context_if_unused(group_id, cid)
        if group.running:
            self._forgotten.add(group)
        else:
            self._close_group(group)

    def _taken_elsewhere(self, group_id: str, context_id: str) -> bool:
        owner = self.context_groups.get(context_id)
        return (owner is not None and owner != group_id) or (
            context_id != group_id
            and (context_id in self._groups or self.adapter.has_group(context_id))
        )

    def _put_context(
        self, group_id: str, group: _GroupApps, context_id: str, *, required: bool
    ) -> None:
        while len(group.contexts) >= MAX_CONTEXTS:
            spare = group.spare_context()
            if spare is None:
                if not required:
                    return
                raise InvalidParamsError(
                    message=f"{MAX_CONTEXTS} conversations of this group are still being "
                    "answered: wait for one to end, cancel one, or send without a contextId"
                )
            del group.contexts[spare]
            self._release_context_if_unused(group_id, spare)
        group.contexts[context_id] = None
        self.context_groups[context_id] = group_id

    def claim_context(
        self, group_id: str, context_id: str | None, *, task_id: str | None = None
    ) -> str:
        existing = self._groups.get(group_id)
        if task_id is not None and existing is not None:
            task_ctx = existing.tasks.by_task.get(task_id)
            if task_ctx is not None and context_id in (None, "", task_ctx):
                if task_ctx == group_id:
                    return group_id
                if task_ctx in existing.contexts:
                    existing.contexts.move_to_end(task_ctx)
                elif not self._taken_elsewhere(group_id, task_ctx):
                    self._put_context(group_id, existing, task_ctx, required=False)
                return task_ctx
        if context_id is None or context_id in ("", group_id):
            return group_id
        if not CONTEXT_ID.fullmatch(context_id):
            raise InvalidParamsError(
                message="invalid contextId: use 1 to 128 characters, only ASCII letters, "
                "digits and . _ : -"
            )
        if self._taken_elsewhere(group_id, context_id):
            raise InvalidParamsError(message="contextId belongs to another group")
        group = self._group_apps(group_id)
        if context_id in group.contexts:
            group.contexts.move_to_end(context_id)
            return context_id
        self._put_context(group_id, group, context_id, required=True)
        return context_id

    def begin_turn(self, group_id: str, task_id: str, context_id: str) -> _GroupApps:
        """Count a running turn. Its end is counted on the group returned: the
        group may be left and joined again meanwhile, with calls of its own."""
        group = self._group_apps(group_id)
        group.running[context_id] += 1
        self.task_contexts[task_id] = context_id
        self.task_contexts.move_to_end(task_id)
        while len(self.task_contexts) > MAX_TASK_CONTEXTS:
            self.task_contexts.popitem(last=False)
        return group

    # -- ASGI --------------------------------------------------------------

    def _app(self, group_id: str, member: str | None) -> Any:
        group = self._group_apps(group_id)
        app = group.apps.get(member)
        if app is not None:
            return app
        handler = DefaultRequestHandler(
            agent_executor=BridgeExecutor(self, group_id, member),
            task_store=group.tasks,
            agent_card=cards.facade_card(self.url(group_id, member), "", "", []),
            push_config_store=group.push,
            push_sender=group.sender,
            push_url_validator=loopback_push_url,
            request_context_builder=_GroupContext(self, group_id),
        )
        group.handlers.append(handler)

        async def card_route(_request: Request) -> Response:
            return JSONResponse(convert.to_json(self.card(group_id, member)))

        routes = [Route(CARD_PATH, card_route, methods=["GET"])]
        routes.extend(create_jsonrpc_routes(handler, "/"))
        app = Starlette(routes=routes)
        group.apps[member] = app
        return app

    def _admit(self, conn: Any) -> bool:
        """Unix socket: whether the connection's user may use the facade,
        from the kernel (SO_PEERCRED or getpeereid). ``conn`` is the
        connection's socket, as the event loop's transport gives it."""
        try:
            if conn is None:
                raise OSError("no socket")
            uid = isolation.peer_credentials(conn).uid
        except (OSError, AttributeError):
            LOG.warning("a2a_facade_peer_unknown")
            return False
        if uid not in self._uids:
            LOG.warning("a2a_facade_peer_refused", uid=uid)
            return False
        return True

    def _refuse(self, scope: dict[str, Any]) -> tuple[int, str] | None:
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        if "origin" in headers:
            return 403, "browser requests are refused"
        if self.path is None:
            # On a port: loopback clients, and no DNS rebinding.
            client = scope.get("client")
            if not client or client[0] not in ("127.0.0.1", "::1"):
                return 403, "loopback only"
            if headers.get("host") not in (f"127.0.0.1:{self.port}", f"localhost:{self.port}"):
                return 403, "bad host"
        scheme, _, token = headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(
            token.encode(), self._token.encode()
        ):
            return 401, "missing or invalid bearer token"
        return None

    @staticmethod
    def _split(path: str) -> tuple[str, str | None, str] | None:
        """``/g/<group>[/m/<member>]<rest>`` -> (group, member, rest)."""
        parts = path.split("/")
        if len(parts) < 3 or parts[0] != "" or parts[1] != "g":  # noqa: PLR2004
            return None
        if not GROUP_ID.fullmatch(parts[2]):
            return None
        group, rest = parts[2], parts[3:]
        member = None
        if len(rest) >= 2 and rest[0] == "m" and rest[1]:  # noqa: PLR2004
            member, rest = unquote(rest[1]), rest[2:]
        return group, member, "/" + "/".join(rest)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        refused = self._refuse(scope)
        target = self._split(scope["path"]) if refused is None else None
        if refused is None and target is None:
            refused = (404, "not found")
        if refused is not None or target is None:
            status, text = refused or (404, "not found")
            await JSONResponse({"error": text}, status_code=status)(scope, receive, send)
            return
        group_id, member, rest = target
        inner = dict(scope)
        inner["path"] = rest
        inner["raw_path"] = rest.encode()
        await self._app(group_id, member)(inner, receive, send)
