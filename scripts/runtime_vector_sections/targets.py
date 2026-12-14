"""Vectors of the runtime-targets.json file: which adapters a group's messages
and events go to, as the Python engine answers it (``Engine.adapter_names``,
``listed_adapters`` and ``unavailable``; ADR-007 Decision 6), for
``runtime/src/targets.rs`` (``runtime/tests/targets_vectors.rs``).

``cases``: seeded registrations (adapters in order, some the restricted
tier's endpoints), config lists (``daemon.adapters``, empty for ``none``) and
groups (pinned lists, empty ones, tier groups, and a group with no row); for
each group, its list, the adapters it goes to and what it waits for.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import random
import types
from typing import Any

from agentconnect.runtime.engine import Engine

FILE = "runtime-targets.json"

NAMES = ["a2a", "webhook", "sse", "mcp", "tier-a", "tier-b"]


def _case(rng: random.Random) -> dict[str, Any]:
    registered = [
        {"name": n, "restricted": n.startswith("tier") or rng.random() < 0.1}
        for n in rng.sample(NAMES, rng.randint(0, len(NAMES)))
    ]
    config = rng.sample([*NAMES, "gone"], rng.randint(0, 3))
    groups: dict[str, dict[str, Any]] = {}
    for g in ("gA", "gB", "gC", "gD"):
        pinned = rng.choice([None, None, [], rng.sample([*NAMES, "gone"], rng.randint(1, 3))])
        groups[g] = {"adapters": pinned, "tier": rng.random() < 0.25}
    engine = types.SimpleNamespace(
        adapters={a["name"]: types.SimpleNamespace(restricted=a["restricted"]) for a in registered},
        config=types.SimpleNamespace(adapter_names=config),
        store=types.SimpleNamespace(
            group=lambda g: None if g not in groups else types.SimpleNamespace(**groups[g])
        ),
        _unregistered=set(),
    )
    for name in ("listed_adapters", "adapter_names", "unavailable"):
        setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
    answers = [
        {
            "group_id": g,
            "listed": engine.listed_adapters(g),
            "names": engine.adapter_names(g),
            "unavailable": engine.unavailable(g),
        }
        for g in [None, *groups, "gZ"]
    ]
    return {"registered": registered, "config": config, "groups": groups, "answers": answers}


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8519)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "Which adapters a group's messages and events go to, as the Python engine "
            "answers it (Engine.listed_adapters, adapter_names and unavailable), over seeded "
            "registrations, config lists and groups (pinned, empty, tier, and one with no row)."
        ),
        "cases": [_case(rng) for _ in range(80)],
    }
