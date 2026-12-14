"""Vectors of the runtime-journal-read.json file: the human's reads of the
audit log (``GET /v0/audit``, ``ApiServer._audit``) and of a group's
transcript (``GET /v0/groups/{gid}/transcript``, ``Engine.transcript``) as
the Python answers them, for the node's routes (``runtime/tests/journal_read_vectors.rs``).

``cases``: seeded worlds on a copy of the data-directory fixture: audit rows
in several groups, suppressed security counts, and transcript entries in an
active and a gone group; each read with its group and ``after``, and its
answer or refusal.
"""

# The probabilities below shape random test inputs; naming each one would
# say nothing more.
# ruff: noqa: PLR2004

import asyncio
import hashlib
import json
import random
import shutil
import tempfile
import types
from pathlib import Path
from typing import Any

from agentconnect.runtime.api import ApiServer
from agentconnect.runtime.engine import DaemonError, Engine
from agentconnect.store import Store

FILE = "runtime-journal-read.json"

DAY = 86_400
GROUPS = ["gA", "gB", "gC"]
PAGE = 200  # what one read answers at most (the store's limit)


def _seed(rng: random.Random, now: int) -> list[list[Any]]:
    """The rows a case starts from, as SQL with its parameters (Rust runs the
    same statements)."""
    group = (
        "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
        "last_own_commit_at) VALUES (?, ?, '', 'none', ?, ?, ?)"
    )
    out: list[list[Any]] = [
        [group, ["gA", "a", "active", now - DAY, now - DAY]],
        [group, ["gB", "b", rng.choice(["active", "left"]), now - DAY, now - DAY]],
    ]
    for k in range(rng.randint(0, 12)):
        out.append(
            [
                "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, "
                "decision, reason, class) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    rng.choice(GROUPS),
                    now - rng.randint(0, DAY),
                    rng.choice(["in", "out"]),
                    f"ac:v0:sender-{rng.randint(0, 2)}",
                    f"m{k}",
                    rng.choice(["a2a.message", "join_request", "ceremony"]),
                    rng.randint(0, 4096),
                    rng.choice(["allow", "drop", "hold"]),
                    rng.choice(["", "rate", "size", "processing_failed"]),
                    rng.choice(["decision", "security"]),
                ],
            ]
        )
    for g in GROUPS:
        for sender in ("ac:v0:sender-0", "ac:v0:sender-1"):
            if rng.random() < 0.3:
                first = now - rng.randint(DAY, 2 * DAY)
                out.append(
                    [
                        "INSERT INTO audit_suppressed (group_id, sender, decision, count, "
                        "first_at, last_at) VALUES (?, ?, ?, ?, ?, ?)",
                        [g, sender, rng.choice(["drop", "hold"]), rng.randint(1, 50), first, now],
                    ]
                )
    for k in range(rng.randint(0, 8)):
        inner = {"kind": "a2a.message", "body": {"text": f"line {k} é"}}
        out.append(
            [
                "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    rng.choice(["gA", "gB"]),
                    now - rng.randint(0, DAY),
                    rng.choice(["in", "out"]),
                    "ac:v0:peer",
                    f"t{k}",
                    "a2a.message",
                    json.dumps(inner),
                ],
            ]
        )
    return out


def _full(now: int) -> list[list[Any]]:
    """One more audit row and transcript entry than a read answers (its
    page, 200), so the page's size is pinned."""
    out = _seed(random.Random(0), now)[:2]  # noqa: S311 - its two groups only
    for k in range(PAGE + 1):
        out.append(
            [
                "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, "
                "decision, reason, class) VALUES ('gA', ?, 'in', 'ac:v0:sender-0', ?, "
                "'a2a.message', 1, 'allow', '', 'decision')",
                [now - PAGE + k, f"m{k}"],
            ]
        )
        out.append(
            [
                "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner) "
                "VALUES ('gA', ?, 'in', 'ac:v0:peer', ?, 'a2a.message', '{}')",
                [now - PAGE + k, f"t{k}"],
            ]
        )
    return out


def _answer(call: Any) -> dict[str, Any]:
    try:
        return {"ok": asyncio.run(call)}
    except DaemonError as e:
        return {"error": e.code, "message": str(e)}


def _case(gen: Any, rng: random.Random, full: bool = False) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            now = gen.START + 80_000
            seed = _full(now) if full else _seed(rng, now)
            with store.tx():
                for sql, params in seed:
                    store._db.execute(sql, params)  # the vectors write the rows as stored
            engine = types.SimpleNamespace(store=store)
            for name in ("transcript", "_group_or_raise"):
                setattr(engine, name, types.MethodType(getattr(Engine, name), engine))
            server = types.SimpleNamespace(daemon=engine)
            reads: list[dict[str, Any]] = []
            for group in (None, "gA", "gB", "gZ"):
                for after in (0, rng.randint(1, 6)):
                    params = {"after": str(after)} | ({} if group is None else {"group": group})
                    reads.append(
                        {
                            "route": "audit",
                            "group_id": group,
                            "after": after,
                            "answer": _answer(ApiServer._audit(server, params, {})),  # ty: ignore[invalid-argument-type]
                        }
                    )
            for group in ("gA", "gB", "gZ"):
                for after in (0, rng.randint(1, 4)):
                    params = {"gid": group, "after": str(after)}
                    reads.append(
                        {
                            "route": "transcript",
                            "group_id": group,
                            "after": after,
                            "answer": _answer(ApiServer._transcript(server, params, {})),  # ty: ignore[invalid-argument-type]
                        }
                    )
            return {"seed_sql": seed, "reads": reads}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 8457)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The human's reads of the audit log (ApiServer._audit) and of a group's "
            "transcript (Engine.transcript) as the Python answers them, on a copy of "
            "testdata/data-dir/daemon.sqlite3 with seeded audit rows, suppressed counts and "
            "transcript entries; each read with its group and after, and its answer or refusal."
        ),
        "cases": [_case(gen, rng) for _ in range(25)] + [_case(gen, rng, full=True)],
    }
