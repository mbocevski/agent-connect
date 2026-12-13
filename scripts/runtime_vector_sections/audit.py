"""Vectors of the runtime-audit.json file: the audit log's rows as the Python
store writes and trims them (``Store.audit_add``, ``audit_class`` and
``_water_level`` in ``agentconnect.store``), for ``store::policy::audit_add``
(``runtime/tests/audit_vectors.rs``).

* ``classes``: a row's class for each decision, kind and reason, in a group
  and not.
* ``water_level``: how many rows the per-group trim takes from each sender.
* ``runs``: seeded runs of ``audit_add`` on a copy of the data-directory
  fixture, with limits small enough that every trim fires: each call, and a
  digest of ``audit`` and ``audit_suppressed`` after it, with the tables in
  full at the end. Floods from one sender, mixed classes, and a group whose
  senders share its rows unevenly.
"""

import hashlib
import json
import random
import shutil
import tempfile
from pathlib import Path
from typing import Any

from agentconnect import store as store_module
from agentconnect.store import Store, audit_class

FILE = "runtime-audit.json"

DECISIONS = [
    "rule_changed",
    "auto_approved",
    "succession_vote",
    "hold_for_approval",
    "drop",
    "approved",
    "rejected",
    "cancelled",
    "expired",
    "deliver",
    "deliver_as_context",
    "close",
    "held",
    "",
]
KINDS = [
    "a2a.message",
    "a2a.task_status",
    "a2a.task_artifact",
    "a2a.agent_card",
    "a2a.task_cancel",
    "control.close",
    "control.pause",
    "control.resume",
    "control.floor",
    "control.leave",
    "knock",
    "trust_rule",
    "",
]
REASONS = [
    "",
    "card_changed",
    "not_human",
    "not_owner",
    "not_for_agents",
    "malformed",
    "part_kind",
    "bad_signature",
    "processing_failed",
    "rate_limited",
    "too_large",
]
FLOOD_SHARE = 0.6
TABLES = {
    "audit": "SELECT * FROM audit ORDER BY seq",
    "audit_suppressed": "SELECT * FROM audit_suppressed ORDER BY group_id, sender, decision",
}


def _tables(store: Store) -> dict[str, Any]:
    return {t: [list(r) for r in store._db.execute(q).fetchall()] for t, q in TABLES.items()}


def _digest(tables: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(tables, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


# Kinds and reasons that tell classes apart, for the full grid.
GRID_KINDS = ["a2a.message", "a2a.task_status", "a2a.agent_card", "control.close", "knock", ""]
GRID_REASONS = ["", "card_changed", "not_human", "processing_failed", "rate_limited"]


def _classes() -> list[Any]:
    grid = [
        (g, d, k, r) for g in ("", "g") for d in DECISIONS for k in GRID_KINDS for r in GRID_REASONS
    ]
    # And each kind and each reason once more, in the cases where it matters.
    grid += [("g", "deliver", k, "") for k in KINDS] + [("g", "drop", "", r) for r in REASONS]
    return [
        {"group_id": g, "decision": d, "kind": k, "reason": r, "class": audit_class(g, d, k, r)}
        for g, d, k, r in grid
    ]


def _water_levels(rng: random.Random) -> list[Any]:
    cases = []
    for _ in range(200):
        counts = sorted((rng.randint(1, 30) for _ in range(rng.randint(1, 6))), reverse=True)
        target = rng.randint(1, sum(counts))
        cases.append(
            {"counts": counts, "target": target, "cut": store_module._water_level(counts, target)}
        )
    return cases


# What a flood sends: one security refusal, or one plain drop, over and over.
FLOODS = [
    {"group_id": "g", "decision": "drop", "kind": "a2a.message", "reason": "not_human"},
    {"group_id": "g", "decision": "drop", "kind": "a2a.message", "reason": "rate_limited"},
]


def _call(rng: random.Random, at: int, senders: list[str], flood: str | None) -> dict[str, Any]:
    common = {
        "at": at,
        "direction": rng.choice(["in", "out", "local"]),
        "msg_id": f"m{rng.randrange(1000)}",
        "size": rng.randint(0, 5000),
    }
    if flood is not None and rng.random() < FLOOD_SHARE:
        return {**common, "sender": flood, **rng.choice(FLOODS)}
    return {
        **common,
        "group_id": rng.choice(["g", "g", "h", ""]),
        "sender": rng.choice(senders),
        "kind": rng.choice(KINDS),
        "decision": rng.choice(DECISIONS),
        "reason": rng.choice(REASONS),
    }


def _replay(gen, keep: dict[str, Any], calls: list[dict[str, Any]]) -> dict[str, Any]:
    """``calls`` one after another on a copy of the fixture, each in a
    transaction of its own, with ``keep``'s limits."""
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            steps = []
            for call in calls:
                with store.tx():
                    store.audit_add(
                        call["group_id"],
                        at=call["at"],
                        direction=call["direction"],
                        sender=call["sender"],
                        msg_id=call["msg_id"],
                        kind=call["kind"],
                        size=call["size"],
                        decision=call["decision"],
                        reason=call["reason"],
                        **keep,
                    )
                steps.append({"call": call, "digest": _digest(_tables(store))})
            return {"limits": keep, "steps": steps, "tables": _tables(store)}
        finally:
            store.close()


def _run(gen, rng: random.Random, n: int) -> dict[str, Any]:
    senders = [f"ac:v0:s{i}" for i in range(rng.randint(2, 5))]
    keep = {
        "keep": rng.choice([None, 12, 30]),
        "keep_group": rng.choice([None, 6, 10]),
        "keep_sender": rng.choice([None, 3, 4, 5]),
    }
    flood = senders[0] if rng.random() < FLOOD_SHARE else None
    calls, at = [], gen.START
    for _ in range(n):
        at += rng.choice([0, 0, 1, 7])
        calls.append(_call(rng, at, senders, flood))
    return _replay(gen, keep, calls)


def _drops(gen, senders: list[str], n: int) -> list[dict[str, Any]]:
    """``n`` plain drops in one group, the senders taking turns."""
    return [
        {
            "group_id": "g",
            "at": gen.START + i,
            "direction": "in",
            "sender": senders[i % len(senders)],
            "msg_id": f"d{i}",
            "kind": "a2a.message",
            "size": 10,
            "decision": "drop",
            "reason": "rate_limited",
        }
        for i in range(n)
    ]


def _scripted(gen) -> list[dict[str, Any]]:
    """The edges a random run misses: a group's limit of a hundred or more,
    where the trim takes 1% more at once, and senders tied at the cut, where
    the one whose oldest row is oldest gives way first."""
    none: dict[str, Any] = {"keep": None, "keep_sender": None}
    return [
        _replay(
            gen, {**none, "keep_group": 100}, _drops(gen, ["ac:v0:a", "ac:v0:b", "ac:v0:c"], 130)
        ),
        # x's oldest row is the oldest and its newest the newest: only the oldest
        # row breaks their tie.
        _replay(
            gen,
            {**none, "keep_group": 3},
            _drops(gen, ["ac:v0:x", "ac:v0:y", "ac:v0:y", "ac:v0:x"], 12),
        ),
        # The human's rule changes and strangers' knock holds are both group
        # "" rows: past the group's share, the knocks give way, never the
        # human's rule changes (security rows).
        _replay(
            gen,
            {"keep": None, "keep_group": 100, "keep_sender": 2000},
            _rule_changes(gen) + _knock_holds(gen, 300),
        ),
    ]


def _rule_changes(gen) -> list[dict[str, Any]]:
    """The human's create, change and disable of a rule, as RuleService
    audits them."""
    hashes = [None, "a" * 64, "b" * 64, "c" * 64]
    return [
        {
            "group_id": "",
            "at": gen.START,
            "direction": "local",
            "sender": "human",
            "msg_id": "",
            "kind": "trust_rule",
            "size": 0,
            "decision": "rule_changed",
            "reason": f"{action} {hashes[i] or '-'} {hashes[i + 1]}",
        }
        for i, action in enumerate(("create", "change", "disable"))
    ]


def _knock_holds(gen, n: int) -> list[dict[str, Any]]:
    """``n`` knocks held for the human, one per stranger, as
    SafetyPolicy.audit_knock writes them."""
    return [
        {
            "group_id": "",
            "at": gen.START + 1 + i,
            "direction": "in",
            "sender": f"stranger-{i}",
            "msg_id": f"m{i}",
            "kind": "knock",
            "size": 100,
            "decision": "hold_for_approval",
            "reason": "knock",
        }
        for i in range(n)
    ]


def vectors(gen):
    rng = random.Random(gen.SEED + 7301)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The audit log's rows as the Python store writes and trims them "
            "(Store.audit_add, audit_class, _water_level): classes, the per-group "
            "trim's cuts, and seeded runs on a copy of testdata/data-dir/daemon.sqlite3 "
            "with each call and a digest of audit and audit_suppressed after it."
        ),
        "classes": _classes(),
        "water_level": _water_levels(rng),
        "runs": [_run(gen, rng, rng.choice([50, 90])) for _ in range(8)] + _scripted(gen),
    }
