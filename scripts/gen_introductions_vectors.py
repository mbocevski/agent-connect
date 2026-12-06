"""Write the introductions vectors: what the Python runtime's introductions
(``agentconnect.runtime.introductions`` and the store's ``introductions``
table, ADR-007 Decision 5, SPEC 7.3) answer and store, so the Rust runtime
(``runtime/src/introductions.rs``, ADR-011 phase 2) can be checked against
them.

* ``testdata/runtime-introductions-store.json``: the store's calls on the
  ``introductions`` table, call by call on a copy of the data-directory
  fixture, with the rows as stored now and then
  (``runtime/tests/introductions_store_vectors.rs``).

``daemon/tests/test_introductions_vectors.py`` recomputes every file, so they
can't drift from the Python.

usage: gen_introductions_vectors.py [--check]
"""

# The probabilities and counts below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import base64
import hashlib
import json
import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from agentconnect.store import Store

ROOT = Path(__file__).resolve().parents[1]
STORE_OUT = ROOT / "testdata" / "runtime-introductions-store.json"
SEED = 2026_12_08
START = 1_735_689_600


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + base64.urlsafe_b64encode(rng.randbytes(32)).decode().rstrip("=")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _cell(value: Any) -> Any:
    return {"hex": bytes(value).hex()} if isinstance(value, (bytes, memoryview)) else value


def _row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    return None if row is None else {k: _cell(v) for k, v in row.items()}


def _table(store: Store) -> list[list[Any]]:
    db = store._db  # the vectors read the rows as stored
    return [
        [_cell(c) for c in r] for r in db.execute("SELECT * FROM introductions ORDER BY intro_id")
    ]


class StoreRun:
    """Random calls on the store's introductions, and what each answered."""

    def __init__(self, rng: random.Random, store: Store) -> None:
        self.rng, self.store = rng, store
        self.groups = [_b64(rng.randbytes(16)) for _ in range(3)]
        self.people = [_identity(rng) for _ in range(5)]
        self.instances = [rng.randbytes(8).hex() for _ in range(4)]
        self.ids: list[str] = []
        self.now = START

    def new_row(self) -> dict[str, Any]:
        rng = self.rng
        kept = [r[0] for r in self.store._db.execute("SELECT intro_id FROM introductions")]
        if kept and rng.random() < 0.1:
            intro_id = rng.choice(kept)  # one already kept: refused
        else:
            intro_id = _b64(rng.randbytes(16))
            self.ids.append(intro_id)
        issued = self.now - rng.randint(-200, 900)
        return {
            "intro_id": intro_id,
            "group_id": rng.choice(self.groups),
            "introducer": rng.choice(self.people[:3]),
            "instance_id": rng.choice(self.instances),
            "introduced": rng.choice(self.people[2:]),
            "issued_at": issued,
            "expires_at": issued + rng.choice([1, 60, 600, 3600]),
            "origin": rng.choice(["human", "agent"]),
            "object": rng.randbytes(rng.randint(0, 40)),
            "sig_key": rng.randbytes(32),
            "received_at": self.now,
            "status": rng.choice(["unused", "unused", "unused", "used", "void"]),
            "request_id": rng.choice([None, None, "req-1", ""]),
        }

    def call(self) -> dict[str, Any]:  # noqa: PLR0911 - one branch per call
        rng, store = self.rng, self.store
        op = rng.choice(
            ["add"] * 4
            + ["get", "count_kept", "next_purge", "unused_of", "count_from", "unused_from"]
            + ["set_status"] * 3
            + ["void", "void", "tick"]
            + ["purge"] * (1 if rng.random() < 0.4 else 0)
        )
        now = self.now
        kept = [r[0] for r in store._db.execute("SELECT intro_id FROM introductions")]
        some_id = (
            rng.choice(kept)
            if kept and rng.random() < 0.7
            else rng.choice([*self.ids, _b64(rng.randbytes(16))])
        )
        if op == "tick":
            self.now += rng.choice([1, 60, 300, 1800, 4000])
            return {"op": op, "args": {"now": self.now}}
        if op == "add":
            row = self.new_row()
            args = {"row": _row(row)}
            try:
                store.add_introduction(row)
            except Exception as e:  # the vectors keep that it raised
                return {"op": op, "args": args, "error": type(e).__name__}
            return {"op": op, "args": args}
        if op == "get":
            return {
                "op": op,
                "args": {"intro_id": some_id},
                "result": _row(store.introduction(some_id)),
            }
        if op == "count_kept":
            return {"op": op, "args": {"now": now}, "result": store.introductions_count(now)}
        if op == "next_purge":
            return {"op": op, "args": {}, "result": store.next_introduction_purge()}
        if op == "unused_of":
            who = rng.choice(self.people)
            rows = store.unused_introductions(introduced=who, now=now)
            return {
                "op": op,
                "args": {"introduced": who, "now": now},
                "result": [_row(r) for r in rows],
            }
        if op in ("count_from", "unused_from"):
            who = rng.choice(self.people)
            f = store.introductions_from if op == "count_from" else store.unused_from
            return {"op": op, "args": {"introducer": who, "now": now}, "result": f(who, now)}
        if op == "set_status":
            status = rng.choice(["used", "void", "unused"])
            request_id = rng.choice([None, "req-2", "req-3"])
            expect = rng.choice(["unused", "unused", "used"])
            args = {
                "intro_id": some_id,
                "status": status,
                "request_id": request_id,
                "expect": expect,
            }
            result = store.set_introduction_status(some_id, status, request_id, expect=expect)
            return {"op": op, "args": args, "result": result}
        if op == "void":
            which = {
                "group_id": rng.choice([None, *self.groups]),
                "introducer": rng.choice([None, None, *self.people[:3]]),
                "introduced": rng.choice([None, None, *self.people[2:]]),
                "instance_id": rng.choice([None, None, *self.instances]),
            }
            return {"op": op, "args": which, "result": store.void_introductions(**which)}
        before = now - rng.choice([0, 300, 3600])
        return {
            "op": op,
            "args": {"expired_before": before},
            "result": store.purge_introductions(before),
        }


def store_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            run = StoreRun(rng, store)
            for i in range(400):
                step = run.call()
                step.setdefault("result", None)
                if i % 20 == 19:
                    step["table"] = _table(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "table": _table(store)})
        finally:
            store.close()
    return {
        "description": (
            "agentconnect.store's calls on the introductions table, call by call on a "
            "copy of testdata/data-dir/daemon.sqlite3, with what each answered (or that "
            "it raised) and the table as stored now and then. Written by "
            "scripts/gen_introductions_vectors.py."
        ),
        "steps": steps,
    }


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                json.dumps(case, separators=(",", ":"), ensure_ascii=False)
                + ("," if j < len(value) - 1 else "")
                for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}{comma}")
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
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_introductions_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
