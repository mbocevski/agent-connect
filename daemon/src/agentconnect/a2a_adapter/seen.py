"""What the adapter has already handled, so at-least-once redelivery (ADR-004)
never reaches the A2A agent twice.

Keys are ``msg_id``s and ``event_id``s. Only their SHA-256 is stored, in the
daemon's encrypted database (SPEC 12: there is no unencrypted on-disk mode),
and the newest :data:`LIMIT` entries are kept. Without the daemon's database
(unit use) the set lives in memory.
"""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agentconnect.a2a_adapter.context import NodeStore

LIMIT = 50_000
PRUNE_EVERY = 1_000


class Seen:
    def __init__(self, store: NodeStore | None) -> None:
        self._store = store
        self._memory: OrderedDict[str, None] = OrderedDict()
        self._n = 0 if store is None else store.a2a_seen_last()

    @staticmethod
    def _h(kind: str, key: str) -> str:
        return hashlib.sha256(f"{kind}\0{key}".encode()).hexdigest()

    def has(self, kind: str, key: str) -> bool:
        h = self._h(kind, key)
        if self._store is None:
            return h in self._memory
        return self._store.a2a_seen_has(h)

    def add(self, kind: str, key: str, *, put: Callable[[str, int], None] | None = None) -> None:
        """Remember ``key``. ``put``, when given, writes the entry (its hash
        and number) in place of the store's own write, along with what must
        be written in the same step."""
        h = self._h(kind, key)
        self._n += 1
        if self._store is None:
            self._memory[h] = None
            while len(self._memory) > LIMIT:
                self._memory.popitem(last=False)
            return
        (put or self._store.a2a_seen_add)(h, self._n)
        if self._n % PRUNE_EVERY == 0:
            self._store.a2a_seen_prune(self._n - LIMIT)

    def close(self) -> None:
        """Nothing to close: the daemon owns its database."""
