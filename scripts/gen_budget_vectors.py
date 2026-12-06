"""Write the tier budget vectors: what the Python runtime's safety policy
answers for a restricted tier's daily budgets (ADR-007 Decision 6), so the
Rust runtime (ADR-011, phase 2) can be checked against them.

* ``testdata/runtime-tier-budget.json``: sequences of received and sent
  messages through ``SafetyPolicy.admit`` and ``SafetyPolicy.outbound``,
  with the engine's own ``Engine._tier_budget`` bound to a stand-in engine
  over a real store (``Store.tier_budget_take`` on a copy of the
  data-directory fixture), on a fake clock that crosses days. Each step
  records the decision, the human's ``tier_budget_exhausted`` notices, and
  the budgets and notice markers as stored (``runtime/tests/budget_vectors.rs``).

``daemon/tests/test_budget_vectors.py`` recomputes every answer, so the
file can't drift from the Python.

usage: gen_budget_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata" / "runtime-tier-budget.json"
SEED = 2026_12_06
GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"  # the data-directory fixture's group (testdata/data-dir.json)
SENDERS = ("ac:v0:alice", "ac:v0:bob")
INNERS = (
    {"v": 0, "kind": "a2a.message", "origin": "agent", "body": {"parts": []}},
    {"v": 0, "kind": "a2a.message", "origin": "human", "body": {"parts": []}},
    {"v": 0, "kind": "a2a.task_status", "origin": "agent", "body": {"task_id": "t"}},
    {"v": 0, "kind": "a2a.task_artifact", "origin": "agent", "body": {"task_id": "t"}},
    {"v": 0, "kind": "control.pause", "origin": "agent", "body": {"reason": "x"}},
)
# Small budgets, so each fills within a sequence.
LIMIT_CHOICES = {
    "endpoint_sends_per_day": (1, 2, 3),
    "connection_messages_per_day": (1, 2, 3),
    "connection_task_updates_per_day": (1, 2),
    "rule_messages_per_day": (2, 3, 5),
    "rule_bytes_per_day": (250, 400, 1000),
}
ADVANCES_MS = (0, 61_000, 61_000, 61_000, 3_600_000, 86_400_000)


def _tables(store: Any) -> dict[str, Any]:
    budgets = store._db.execute("SELECT key, day, used FROM tier_budgets ORDER BY key").fetchall()
    told = store._db.execute(
        "SELECT key, value FROM kv WHERE key LIKE 'tier/exhausted/%' ORDER BY key"
    ).fetchall()
    return {"budgets": [list(r) for r in budgets], "told": [list(r) for r in told]}


def _sequence(rng: random.Random, store: Any, *, burst: bool) -> dict[str, Any]:
    from agentconnect.clock import FakeClock, unix_seconds  # noqa: PLC0415
    from agentconnect.policy import Inbound, Outbound, SafetyPolicy, Settings  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415
    from agentconnect.runtime.tier import restricted_limits  # noqa: PLC0415

    store._db.execute("DELETE FROM tier_budgets")
    store._db.execute("DELETE FROM kv WHERE key LIKE 'tier/exhausted/%'")
    clock = FakeClock()  # starts at 2025-01-01T00:00:00Z, as START
    tier = rng.random() < 0.85
    rule = rng.choice(["rule/r1", "rule/r2", f"group/{GROUP}"])
    raw = {name: rng.choice(values) for name, values in LIMIT_CHOICES.items()}
    if burst:
        # The rate limit fills first: a message it drops takes no budget.
        raw |= {
            "sender_per_minute": 1,
            "endpoint_sends_per_day": 4,
            "connection_messages_per_day": 4,
        }
    limits = restricted_limits(raw)
    calls: list[str] = []

    def record(group_id: str | None, kind: str, cause: str | None, data: dict[str, Any]) -> Any:
        calls.append(f"record:{group_id}:{kind}:{cause}:{json.dumps(data)}")
        return {"kind": kind}

    engine = types.SimpleNamespace(
        store=store,
        now=lambda: unix_seconds(clock),
        tier_limits=lambda g: dict(limits) if tier and g == GROUP else None,
        _tier_rule=lambda _g: rule,
        _record=record,
        _notify_soon=lambda events: calls.append(f"notify:{json.dumps(events)}"),
    )
    policy = SafetyPolicy(Settings(), store, clock)
    policy.tier_limits = engine.tier_limits
    policy.tier_budget = types.MethodType(Engine._tier_budget, engine)
    steps = []
    for _ in range(30):
        step: dict[str, Any] = {
            "advance_ms": rng.choice((0, 0, 0, 61_000) if burst else ADVANCES_MS)
        }
        clock.advance(step["advance_ms"] / 1000)
        inner = json.loads(json.dumps(rng.choice(INNERS)))
        size = rng.choice([100, 100, 100, 150])
        calls.clear()
        if rng.random() < 0.55:
            fields = {
                "sender": rng.choice(SENDERS),
                "instance": rng.choice(["i1", "i2"]),
                "replayed": rng.random() < 0.15,
                "requested": rng.random() < 0.8,
                "trigger": False,
            }
            m = Inbound(
                GROUP,
                fields["sender"],
                fields["instance"],
                inner,
                size,
                None,
                0,
                20,
                True,
                replayed=fields["replayed"],
                requested=fields["requested"],
            )
            d = policy.admit(m)
            decided = None if d is None else [str(d.verdict), d.reason]
            step |= {"op": "admit", "inner": inner, "size": size} | fields
        else:
            fields = {
                "instance": rng.choice(["i1", "i2"]),
                "internal": rng.random() < 0.15,
            }
            o = Outbound(GROUP, "ac:v0:me", fields["instance"], inner, size, fields["internal"])
            d = policy.outbound(o)
            decided = [str(d.verdict), d.reason]
            step |= {"op": "outbound", "inner": inner, "size": size} | fields
        steps.append(step | {"decided": decided, "calls": list(calls)} | _tables(store))
    return {"tier": tier, "rule": rule, "limits": raw, "steps": steps}


def budget_vectors() -> dict[str, Any]:
    """Sequences of decisions on a tier group's daily budgets."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            sequences = [_sequence(rng, store, burst=i >= 25) for i in range(30)]
        finally:
            store.close()
    return {"sequences": sequences}


def render(data: dict[str, Any]) -> str:
    """One sequence per line, compact within it."""
    items = data["sequences"]
    lines = ['{"sequences": [']
    lines.extend(
        json.dumps(s, separators=(",", ":")) + ("," if i < len(items) - 1 else "")
        for i, s in enumerate(items)
    )
    lines.append("]}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {OUT: render(budget_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_budget_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
