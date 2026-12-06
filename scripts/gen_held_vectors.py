"""Write the held-message vectors: what the Python runtime keeps of the
messages held for the human's approval and of a group's safety settings
(SPEC 10.2), so the Rust runtime (ADR-011, phase 2g) can be checked against
them.

* ``testdata/runtime-held-store.json``: the store's ``held`` and
  ``group_safety`` tables (``agentconnect.store``: ``add_held``, ``held``,
  ``held_items``, ``set_held_status``, ``held_load``, ``safety_overrides``
  and ``set_safety_overrides``), call by call on a copy of the
  data-directory fixture, with the rows as stored
  (``runtime/tests/held_store_vectors.rs``).

``daemon/tests/test_held_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_held_vectors.py [--check]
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
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
STORE_OUT = ROOT / "testdata" / "runtime-held-store.json"
SEED = 2026_12_06
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
STEPS = 300

GROUPS = ("gHELDAAAAAAAAAAAAAAAAA", "gHELDBBBBBBBBBBBBBBBBB")
SENDERS = ("ac:v0:alice", "ac:v0:bob", "ac:v0:éve")
INSTANCES = ("", "i-1", "i-2")
STATUSES = ("pending", "approved", "rejected", "expired", "dropped")
KNOBS = ("approve_inbound", "approve_outbound", "max_message_bytes", "approval_ttl_secs")
TABLES = {"held": "hold_id", "group_safety": "group_id"}


def _tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [list(row) for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in TABLES.items()
    }


def _hold_id(rng: random.Random, store: Any) -> str:
    """A hold id: one already stored, now and then, else a new one."""
    kept = [str(r[0]) for r in store._db.execute("SELECT hold_id FROM held")]
    if kept and rng.random() < 0.5:
        return rng.choice(kept)
    return "h" + rng.randbytes(6).hex()


def _payload(rng: random.Random) -> Any:
    """A queued send, as the outbox keeps one: nested, in key order, with
    text no ASCII escape spells the same."""
    body = {"text": rng.choice(["hi", "héllo ✓", "a\nb", ""]), "n": rng.randint(-3, 9)}
    if rng.random() < 0.3:
        body["parts"] = [{"kind": "text", "x": rng.random() < 0.5}, None, 1.5]
    return {
        "msg_id": "m" + rng.randbytes(4).hex(),
        "inner": {"kind": "a2a.message", "body": body},
        "hop": rng.randint(0, 3),
    }


def _item(rng: random.Random, store: Any, now: int) -> dict[str, Any]:
    direction = rng.choice(["in", "out"])
    item: dict[str, Any] = {
        "hold_id": _hold_id(rng, store),
        "group_id": rng.choice(GROUPS),
        "direction": direction,
        "sender": rng.choice(SENDERS),
        "msg_id": "m" + rng.randbytes(4).hex(),
        "kind": rng.choice(["a2a.message", "a2a.task_update", "a2a.agent_card"]),
        "size": rng.randint(0, 5000),
        "task_id": rng.choice([None, None, "t1", "t2"]),
        "created_at": now,
        "expires_at": now + rng.choice([0, 60, 3600]),
    }
    if rng.random() < 0.8:
        item["instance"] = rng.choice(INSTANCES)
    if direction == "in":
        item["inbox_seq"] = rng.choice([None, rng.randint(1, 50)])
    else:
        item["payload"] = _payload(rng)
    return item


def _overrides(rng: random.Random) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for knob in rng.sample(KNOBS, rng.randint(0, 3)):
        out[knob] = rng.choice([True, False, 0, 4096, 86_400])
    if rng.random() < 0.3:
        out["senders"] = {rng.choice(SENDERS): {"msgs_per_min": rng.randint(1, 60)}}
    return out


def _op(rng: random.Random, store: Any, now: int) -> dict[str, Any]:  # noqa: PLR0911
    """One store call on the held and safety tables, with random arguments,
    and what it answered."""
    op = rng.choice(
        ["add_held"] * 5
        + ["set_held_status"] * 3
        + ["held", "held_items", "held_load", "safety_overrides"] * 2
        + ["set_safety_overrides"] * 2
    )
    if op == "add_held":
        item = _item(rng, store, now)
        store.add_held(item)
        return {"op": op, "args": {"item": item}}
    if op == "set_held_status":
        hold_id = _hold_id(rng, store)
        status = rng.choice(STATUSES[1:])
        result = store.set_held_status(hold_id, status)
        return {"op": op, "args": {"hold_id": hold_id, "status": status}, "result": result}
    if op == "held":
        hold_id = _hold_id(rng, store)
        return {"op": op, "args": {"hold_id": hold_id}, "result": store.held(hold_id)}
    if op == "held_items":
        status = rng.choice(STATUSES)
        return {"op": op, "args": {"status": status}, "result": store.held_items(status)}
    if op == "held_load":
        args = {
            "group_id": rng.choice(GROUPS),
            "direction": rng.choice(["in", "out"]),
            "instance": rng.choice(INSTANCES),
            "identity": rng.choice(SENDERS),
        }
        return {"op": op, "args": args, "result": list(store.held_load(**args))}
    group = rng.choice(GROUPS)
    if op == "safety_overrides":
        return {"op": op, "args": {"group_id": group}, "result": store.safety_overrides(group)}
    overrides = _overrides(rng)
    store.set_safety_overrides(group, overrides)
    return {"op": op, "args": {"group_id": group, "overrides": overrides}}


def store_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s held and safety calls on a copy of the
    data-directory fixture, for ``testdata/runtime-held-store.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(STEPS):
                step = _op(rng, store, START + i)
                step.setdefault("result", None)
                if i % 20 == 19:
                    step["tables"] = _tables(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _tables(store)})
        finally:
            store.close()
    return {"steps": steps}


def _compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        lines.append(f"{json.dumps(key)}: [")
        lines.extend(
            _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
        )
        lines.append("]" + comma)
    lines.append("}")
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {STORE_OUT: render(store_vectors())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_held_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
