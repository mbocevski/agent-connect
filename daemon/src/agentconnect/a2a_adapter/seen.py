"""What the adapter has already handled, so at-least-once redelivery (ADR-004)
never reaches the A2A agent twice.

Keys are ``msg_id``s and ``event_id``s. Only their SHA-256 is stored, in the
daemon's encrypted database (SPEC 12: there is no unencrypted on-disk mode),
and the newest :data:`LIMIT` entries are kept. Without the daemon's database
(unit use) the set lives in memory. Older daemons kept it in a plain SQLite
file in the data directory: its entries move into the database and the file
is deleted.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from agentconnect.a2a_adapter.context import NodeStore
    from agentconnect.store import Store  # noqa: TID251 - the type bind_store gives it

LIMIT = 50_000
PRUNE_EVERY = 1_000


class Seen:
    def __init__(self, store: Store | NodeStore | None, legacy: Path | None = None) -> None:
        """``legacy`` is only for the daemon's own store: it is taken over in
        one transaction."""
        self._store = store
        self._memory: OrderedDict[str, None] = OrderedDict()
        self._n = 0 if store is None else store.a2a_seen_last()
        if store is not None and legacy is not None:
            self._import(cast("Store", store), legacy)

    def _import(self, store: Store, legacy: Path) -> None:
        """Move an older daemon's plain file into the database, oldest
        first and in one transaction (row by row it took minutes for a full
        file), then delete it with its journal files."""
        if legacy.exists():
            try:
                # An escaped URI: a `#` or `?` in the path would cut a raw one
                # short and open another file.
                old = sqlite3.connect(legacy.resolve().as_uri() + "?mode=ro", uri=True)
                try:
                    rows = old.execute("SELECT h FROM seen ORDER BY n").fetchall()
                finally:
                    old.close()
            except sqlite3.Error:
                rows = []  # unreadable: at worst one redelivery reaches the agent
            with store.tx():
                for (h,) in rows[-LIMIT:]:
                    self._n += 1
                    store.a2a_seen_add(str(h), self._n)
                store.a2a_seen_prune(self._n - LIMIT)
        for suffix in ("", "-wal", "-shm", "-journal"):
            legacy.with_name(legacy.name + suffix).unlink(missing_ok=True)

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
