"""Seeded randomness for tests. The identity, its instance and the core MLS
client are the runtime's (``runtime/src/identity.rs``, ``runtime/src/data_dir.rs``).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class Seeded:
    """Seeded randomness for tests (guessable keys: never in production)."""

    seed: int

    def derive(self, label: str) -> int:
        digest = hashlib.sha256(f"{self.seed}:{label}".encode()).digest()
        return int.from_bytes(digest[:8], "big")
