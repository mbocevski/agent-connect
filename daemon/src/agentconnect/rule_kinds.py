"""The standing rules' kinds as the human's tools name them (ADR-007): each
kind's name and the caps a new rule of it gets unless told otherwise.

The CLI reads these to fill in a rule's caps before it asks the daemon;
the daemon checks every rule itself, whatever a client sends.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Caps:
    """What a rule may approve (ADR-007 Decision 7). ``lifetime_secs`` ``None``:
    a connection has no lifetime."""

    new_per_hour: int
    new_per_day: int
    open_at_once: int
    lifetime_secs: int | None


PINNED = "pinned"
OWNER_DOMAIN = "owner_domain"
INTRODUCTIONS = "introductions"
OPEN = "open"

#: Each kind's caps for a rule created without its own.
DEFAULT_CAPS: dict[str, Caps] = {
    PINNED: Caps(new_per_hour=10, new_per_day=20, open_at_once=50, lifetime_secs=None),
    OWNER_DOMAIN: Caps(new_per_hour=5, new_per_day=20, open_at_once=20, lifetime_secs=30 * 86_400),
    INTRODUCTIONS: Caps(new_per_hour=2, new_per_day=5, open_at_once=10, lifetime_secs=7 * 86_400),
    OPEN: Caps(new_per_hour=4, new_per_day=24, open_at_once=16, lifetime_secs=86_400),
}
