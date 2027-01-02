"""A Python adapter as the Rust node takes it (internal; ADR-011 section 3).

``agentconnect_core.Node.start_with_adapters`` hands each delivery and event
to an adapter as JSON text, so the binding needs none of this package's
types. :class:`NodeAdapter` is that face of an adapter that keeps nothing:
it reads the node's JSON into the objects the adapter takes, as the Python
runtime builds them, and answers in JSON text again.

Only an adapter that keeps nothing runs on the node. An adapter that keeps
what it acknowledged (``withdraw``, ``bind_store``, ``bind_clock``) is
refused here, with an error naming it and the hook: the node can't take
back what a Python adapter keeps inside the step that ends a connection. The
A2A adapter keeps messages too, but on the node it keeps them in the node's
store (``bind_node_store``), which takes them back itself, so it runs. The
binding refuses the same hooks on the face. An adapter that waits before
handing a delivery over (``bind_deliverable``) gets the node's check of
whether it is still due, one that keeps its events until a callback took them
(``bind_events``) an :class:`EventQueue` of its own in the node's store, and
one that sends (``on_outbound``) a send of its own, which the node's start
waits for it to take.

The refusal goes by hook name only: an adapter that keeps deliveries some
other way (a list of its own, say) has none of those hooks and is taken.
Keeping nothing is its author's promise, which the node can't check, and
the node never asks it to give anything back.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Protocol

import agentconnect_core as ac

from .adapter import (
    Capabilities,
    Delivery,
    DeliveryResult,
    Event,
    GroupView,
    OutboundSend,
    Sender,
    SendReceipt,
    enrich_event_data,
)
from .runtime import ApiError

if TYPE_CHECKING:
    from agentconnect_core._native import A2AStore, AdapterSend

#: The hooks the node can't honour yet, each with why.
REFUSED: dict[str, str] = {
    "withdraw": "keeps messages after acknowledging them, "
    "which the node can't take back from a Python adapter",
    "bind_store": "keeps a durable feed, which the node can't take back from a Python adapter",
    "bind_clock": "stamps what it keeps, which the node can't take back from a Python adapter",
}


class Receives(Protocol):
    """What the node needs of an adapter. It may also have
    ``on_outbound(send)``, ``close()``, ``bind_deliverable(check)``,
    ``bind_node_store(store)``, ``bind_capabilities_changed(notify)``,
    ``try_card(now)``, ``ignored_cancel(group)``, a ``restricted`` flag and a
    ``times_deliveries`` flag: it bounds its own ``deliver``, which the node
    then cancels only as it stops."""

    name: str

    def capabilities(self) -> Capabilities: ...

    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult: ...

    async def on_event(self, group: GroupView | None, event: Event) -> None: ...


class NodeQueue(Protocol):
    """The binding's event queue (``agentconnect_core.EventQueue``): one
    adapter's, by the name it registered with, payloads as JSON text."""

    def add(self, event_id: str, payload: str) -> bool: ...
    def events(self, group_id: str | None = None, limit: int = 100) -> list[tuple[int, str]]: ...
    def groups(self) -> list[str | None]: ...
    def done(self, seq: int) -> None: ...


class EventQueue:
    """An adapter's own event queue in the node's store: its events stay
    until it finishes them, a restart included. Events only: the step that
    ends a connection doesn't take back what is queued here, so an adapter
    must not queue a message. No call takes an adapter's
    name, so it reaches nothing but its own. Every call raises when the node
    can't answer (it has stopped, say)."""

    __slots__ = ("_queue",)

    def __init__(self, queue: NodeQueue) -> None:
        self._queue = queue

    def add(self, event_id: str, payload: dict[str, Any]) -> bool:
        """Queue an event; ``False`` if it is queued already."""
        return self._queue.add(event_id, json.dumps(payload, sort_keys=True))

    def events(
        self, group_id: str | None = None, limit: int = 100
    ) -> list[tuple[int, dict[str, Any]]]:
        """The events queued for ``group_id`` (``None``: about no group),
        oldest first, each with its number."""
        return [(seq, json.loads(text)) for seq, text in self._queue.events(group_id, limit)]

    def groups(self) -> list[str | None]:
        """The groups (``None``: no group) with queued events."""
        return self._queue.groups()

    def done(self, seq: int) -> None:
        """Take an event off the queue, once a callback took it."""
        self._queue.done(seq)


class NodeAdapter:
    """``adapter``'s face for the Rust node. Raises ``ValueError`` for an
    adapter with a hook the node can't honour yet, naming it and the hook.
    The refusal goes by hook name: keeping nothing otherwise is the adapter
    author's promise."""

    __slots__ = ("_adapter", "_changed", "name", "restricted", "times_deliveries")

    def __init__(self, adapter: Receives) -> None:
        name = getattr(adapter, "name", None)
        if not isinstance(name, str):
            msg = "an adapter's name is a string"
            raise ValueError(msg)
        in_the_node = hasattr(adapter, "bind_node_store")
        for hook, why in REFUSED.items():
            if hasattr(adapter, hook) and not in_the_node:
                msg = f"adapter {name!r} has {hook}: it {why}, so it can't run on the node"
                raise ValueError(msg)
        self._adapter = adapter
        self._changed: Callable[[str], None] | None = None
        self.name = name
        self.restricted = bool(getattr(adapter, "restricted", False))
        self.times_deliveries = bool(getattr(adapter, "times_deliveries", False))

    def capabilities_json(self) -> str:
        """The adapter's capabilities, as the node reads them."""
        caps = self._adapter.capabilities()
        unavailable = caps.card_unavailable
        return json.dumps(
            {
                "accepts": list(caps.accepts),
                "agent_card": caps.agent_card,
                "card_expected": caps.card_expected,
                "card_unavailable": None if unavailable is None else unavailable._asdict(),
                "answers": caps.answers,
            }
        )

    async def deliver_json(self, view: str, delivery: str) -> str:
        """Hand the node's delivery over: ``"ack"`` only when the adapter
        says ``ACK``. An exception reaches the node, which retries it."""
        group = _view(view)
        inner = _delivery(delivery)
        result = await self._adapter.deliver(group, inner.sender, inner.to, inner)
        return "ack" if result is DeliveryResult.ACK else "retry"

    async def event_json(self, view: str | None, event: str) -> None:
        """Hand the node's event over. An exception reaches the node, which
        retries it."""
        raw: dict[str, Any] = json.loads(event)
        await self._adapter.on_event(
            None if view is None else _view(view),
            Event(
                type=str(raw["type"]),
                group_id=None if raw.get("group_id") is None else str(raw["group_id"]),
                data=enrich_event_data(dict(raw.get("data") or {})),
                event_id=str(raw.get("event_id", "")),
            ),
        )

    def _bind_deliverable(self, check: Callable[[str, str, str, str], bool]) -> None:
        """The node's check of whether a delivery is still due, which an
        adapter that waits before handing one over asks after its wait
        (``bind_deliverable``): by the delivery's group, sender, instance
        and message id. It raises when the node can't answer, never answers
        ``False`` for that."""
        hook = getattr(self._adapter, "bind_deliverable", None)
        if hook is not None:
            hook(lambda d: check(d.group_id, d.sender.identity, d.sender.instance_id, d.msg_id))

    def _bind_events(self, queue: NodeQueue) -> None:
        """The adapter's event queue on the node, for one that keeps its
        events until a callback took them (``bind_events``)."""
        hook = getattr(self._adapter, "bind_events", None)
        if hook is not None:
            hook(EventQueue(queue))

    def _bind_a2a_store(self, store: A2AStore) -> None:
        """The node's tables for the A2A adapter (``bind_node_store``), which
        keeps its context, tasks and seen set there.

        Having that hook lifts the refusal of :data:`REFUSED`: this class
        takes the adapter although it keeps messages, on its author's promise
        that on the node it keeps them in this store only. The node takes
        back what is there when a connection ends, and can't see what is
        kept anywhere else."""
        hook = getattr(self._adapter, "bind_node_store", None)
        if hook is not None:
            hook(store)

    def _bind_capabilities_changed(self, changed: Callable[[str], None]) -> None:
        """The node keeps the capabilities it read at registration: an adapter
        whose own change later (``bind_capabilities_changed``) tells it."""
        self._changed = changed
        hook = getattr(self._adapter, "bind_capabilities_changed", None)
        if hook is not None:
            hook(lambda: changed(self.capabilities_json()))

    async def _try_card(self, now: str | None) -> None:
        """The status was asked for while the adapter's Agent Card isn't loaded
        (``try_card``). With ``now`` this returns once the try has ended."""
        hook = getattr(self._adapter, "try_card", None)
        if hook is not None:
            await hook(now=now is not None)

    async def _outbound(self, send: AdapterSend) -> None:
        """The adapter's own start (``on_outbound``), with its send on the
        node. An exception fails the node's start."""
        hook = getattr(self._adapter, "on_outbound", None)
        if hook is not None:
            await hook(_sender(send))
            caps = self._adapter.capabilities()
            if (
                self._changed is not None
                and caps.agent_card is None
                and caps.card_unavailable is not None
            ):
                self._changed(self.capabilities_json())

    async def _close(self) -> None:
        """The node stops: the adapter releases its workers and connections
        (``close``). An exception is the node's to log, by name."""
        hook = getattr(self._adapter, "close", None)
        if hook is not None:
            await hook()

    def ignored_cancel(self, group: str) -> None:
        """The node gave up waiting for a cancelled handler of ``group``."""
        hook = getattr(self._adapter, "ignored_cancel", None)
        if hook is not None:
            hook(group)


def _sender(send: AdapterSend) -> OutboundSend:
    """The node's ``send`` as the Python runtime gives it to an adapter: a
    refusal raises :class:`~agentconnect.runtime.ApiError` with its ``code``."""

    async def outbound(  # noqa: PLR0913 - the signature adapters call
        group_id: str,
        body: dict[str, Any],
        to: list[str] | None = None,
        kind: str = "a2a.message",
        reply_to: list[str] | None = None,
        *,
        addressee: list[str] | None = None,
        instance: str | None = None,
    ) -> SendReceipt:
        try:
            receipt = send(
                group_id,
                json.dumps(body),
                to,
                kind,
                reply_to,
                addressee=addressee,
                instance=instance,
            )
        except ac.AdapterSendError as e:
            raise _refused(e) from None

        async def withdraw() -> None:
            try:
                receipt.withdraw()
            except ac.AdapterSendError as e:
                raise _refused(e) from None

        return SendReceipt(
            receipt.msg_id,
            held=receipt.held,
            hold_id=receipt.hold_id,
            to=receipt.to,
            withdraw=withdraw if receipt.held else None,
        )

    return outbound


def _refused(e: ac.AdapterSendError) -> ApiError:
    return ApiError(e.status, e.code, str(e))


def _view(text: str) -> GroupView:
    raw: dict[str, Any] = json.loads(text)
    holder = raw.get("floor_holder")
    return GroupView(
        group_id=str(raw["group_id"]),
        name=str(raw["name"]),
        purpose=str(raw["purpose"]),
        epoch=int(raw["epoch"]),
        floor=str(raw["floor"]),
        floor_holder=None if holder is None else str(holder),
    )


def _delivery(text: str) -> Delivery:
    return Delivery.from_json(json.loads(text))
