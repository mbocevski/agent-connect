"""Where the A2A adapter keeps a group's context: the messages it shows the
local agent alongside the next one addressed to it.

The adapter decides what to keep and makes each entry. In memory by default,
as the Python runtime runs it: :class:`MemoryContext`. On the Rust node the
node's store keeps it (:class:`NodeContext`), so the step that ends a sender's
connection takes the sender's messages back in its own transaction (ADR-011).
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Collection
from typing import TYPE_CHECKING, Any, Literal, Protocol

from agentconnect.adapter import Delivery

if TYPE_CHECKING:
    from agentconnect.a2a_adapter.seen import Seen


class Context(Protocol):
    """The kept context of every group."""

    def keep(self, d: Delivery, entry: dict[str, Any], cap: int) -> None:
        """Keep ``entry``, made of ``d``; its group keeps its newest ``cap``."""
        ...

    def entries(self, group_id: str) -> list[dict[str, Any]]:
        """What ``group_id`` keeps, oldest first."""
        ...

    def told(self, group_id: str, seen: Seen, key: str) -> None:
        """The local agent took the message ``key`` with ``group_id``'s
        context: the message is ``seen``, and the context forgotten."""
        ...

    def forget(self, group_id: str) -> None:
        """Forget what ``group_id`` keeps: the group ended."""
        ...

    def withdraw(
        self, group_id: str, identity: str, instances: Collection[str] | None
    ) -> list[dict[str, Any]]:
        """Forget what ``identity`` (only its ``instances``, when given) sent
        in ``group_id``: the entries, oldest first."""
        ...


class MemoryContext:
    """In memory: lost on a restart."""

    def __init__(self) -> None:
        # Per group: (the sending instance, the entry the agent gets).
        self._groups: dict[str, deque[tuple[str, dict[str, Any]]]] = {}

    def keep(self, d: Delivery, entry: dict[str, Any], cap: int) -> None:
        kept = self._groups.setdefault(d.group_id, deque(maxlen=cap))
        kept.append((d.sender.instance_id, entry))

    def entries(self, group_id: str) -> list[dict[str, Any]]:
        return [entry for _, entry in self._groups.get(group_id, ())]

    def told(self, group_id: str, seen: Seen, key: str) -> None:
        seen.add("m", key)
        self.forget(group_id)

    def forget(self, group_id: str) -> None:
        self._groups.pop(group_id, None)

    def withdraw(
        self, group_id: str, identity: str, instances: Collection[str] | None
    ) -> list[dict[str, Any]]:
        kept = self._groups.get(group_id)
        if kept is None:
            return []

        def theirs(item: tuple[str, dict[str, Any]]) -> bool:
            instance, entry = item
            return bool(entry["sender"] == identity) and (
                instances is None or instance in instances
            )

        gone = [entry for instance, entry in kept if theirs((instance, entry))]
        rest = [item for item in kept if not theirs(item)]
        kept.clear()
        kept.extend(rest)
        return gone


class NodeStore(Protocol):
    """The Rust node's tables for this adapter (``agentconnect_core``'s
    ``A2AStore``). Every call raises ``RuntimeError`` when the node can't
    answer (stopped, or its store failing)."""

    def now(self) -> int: ...

    def has_group(self, group_id: str) -> bool: ...

    def a2a_context_keep(  # noqa: PLR0913, PLR0917 - the row's columns
        self, group_id: str, sender: str, instance: str, msg_id: str, entry: str, cap: int
    ) -> bool: ...

    def a2a_context(self, group_id: str) -> list[str]: ...

    def a2a_context_forget(self, group_id: str) -> None: ...

    def a2a_told(self, group_id: str, h: str, n: int) -> None: ...

    def a2a_task(self, task_id: str) -> tuple[str, str, str, str] | None: ...

    def a2a_task_put(  # noqa: PLR0913 - the row's columns
        self,
        task_id: str,
        *,
        group_id: str,
        requester: str,
        instance: str,
        msg_id: str,
        now: int,
        keep: int,
    ) -> None: ...

    def a2a_seen_has(self, h: str) -> bool: ...

    def a2a_seen_last(self) -> int: ...

    def a2a_seen_add(self, h: str, n: int) -> None: ...

    def a2a_seen_prune(self, upto: int) -> None: ...

    def request_asks(self, group_id: str, msg_id: str, identity: str, instance: str) -> bool: ...

    def sender_now(
        self, group_id: str, identity: str, msg_id: str
    ) -> Literal["member", "gone", "returned"]: ...

    def facade_pause(self, group_id: str) -> str | None: ...

    def pause_text(self, group_id: str, reason: str) -> str: ...


class NodeContext:
    """In the Rust node's store."""

    def __init__(self, store: NodeStore) -> None:
        self._store = store

    def keep(self, d: Delivery, entry: dict[str, Any], cap: int) -> None:
        # The node keeps nothing of a message whose sender's connection ended
        # meanwhile; it is acknowledged like any other then.
        self._store.a2a_context_keep(
            d.group_id,
            d.sender.identity,
            d.sender.instance_id,
            d.msg_id,
            json.dumps(entry),
            cap,
        )

    def entries(self, group_id: str) -> list[dict[str, Any]]:
        return [json.loads(entry) for entry in self._store.a2a_context(group_id)]

    def told(self, group_id: str, seen: Seen, key: str) -> None:
        # In one transaction: a failure hands the message over again with
        # its context, never without it.
        seen.add("m", key, put=lambda h, n: self._store.a2a_told(group_id, h, n))

    def forget(self, group_id: str) -> None:
        self._store.a2a_context_forget(group_id)

    def withdraw(
        self, group_id: str, identity: str, instances: Collection[str] | None
    ) -> list[dict[str, Any]]:
        msg = "the node withdraws what it keeps, in the step that ends a connection"
        raise RuntimeError(msg)
