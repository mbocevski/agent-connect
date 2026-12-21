"""Vectors of the runtime-a2a-store.json file: the A2A adapter's task map
and seen set as the Python store keeps them (``a2a_task_put``,
``a2a_task``, ``a2a_seen_has``, ``a2a_seen_last``, ``a2a_seen_add`` and
``a2a_seen_prune`` in ``agentconnect.store``), for ``store::a2a``
(``runtime/tests/a2a_store_vectors.rs``), which the node keeps for the
adapter.

``runs``: seeded runs of those calls on a copy of the data-directory
fixture, each call with its arguments, what it answered, and a digest of
the two tables after it, with the tables in full at the end; and a scripted
run for the edges a random run seldom reaches.
"""

import hashlib
import json
import random
import shutil
import tempfile
from pathlib import Path
from typing import Any

from agentconnect.store import Store

FILE = "runtime-a2a-store.json"

TABLES = {
    "a2a_agent_tasks": "SELECT * FROM a2a_agent_tasks ORDER BY task_id",
    "a2a_seen": "SELECT * FROM a2a_seen ORDER BY h",
}
GROUPS = ["g", "h"]
PEOPLE = ["ac:v0:a", "ac:v0:b"]
INSTANCES = ["0000000000000001", "0000000000000002"]
TASKS = ["t1", "t2", "t3", "t4", "t5", "restricted\0t1"]
MSGS = [f"m{n}" for n in range(6)]
HASHES = [hashlib.sha256(f"h{n}".encode()).hexdigest() for n in range(8)]


def _tables(store: Store) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored
    return {t: [list(r) for r in db.execute(q).fetchall()] for t, q in TABLES.items()}


def _digest(tables: dict[str, Any]) -> str:
    text = json.dumps(tables, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _call(rng: random.Random, at: int, n: int) -> tuple[str, dict[str, Any]]:
    op = rng.choice(
        [
            "a2a_task_put",
            "a2a_task_put",
            "a2a_task",
            "a2a_seen_has",
            "a2a_seen_last",
            "a2a_seen_add",
            "a2a_seen_add",
            "a2a_seen_prune",
        ]
    )
    return op, {
        "a2a_task_put": {
            "task_id": rng.choice(TASKS),
            "group_id": rng.choice(GROUPS),
            "requester": rng.choice(PEOPLE),
            "instance": rng.choice(INSTANCES),
            "msg_id": rng.choice(MSGS),
            "now": at,
            "keep": rng.choice([1, 2, 3]),
        },
        "a2a_task": {"task_id": rng.choice(TASKS)},
        "a2a_seen_has": {"h": rng.choice(HASHES)},
        "a2a_seen_last": {},
        "a2a_seen_add": {"h": rng.choice(HASHES), "n": n},
        "a2a_seen_prune": {"upto": rng.randint(0, n)},
    }[op]


def _run(store: Store, op: str, a: dict[str, Any]) -> Any:
    if op == "a2a_task_put":
        args = {k: v for k, v in a.items() if k != "task_id"}
        return store.a2a_task_put(a["task_id"], **args)
    if op == "a2a_task":
        got = store.a2a_task(a["task_id"])
        return None if got is None else list(got)
    return getattr(store, op)(*a.values())


def _scripted(gen: Any) -> list[tuple[str, dict[str, Any]]]:
    """One instance's tasks past its keep, newest kept, the same second
    broken by insertion; a task put again; another instance untouched; and
    the seen set numbered, a key added twice and pruned."""
    at, a, i1, i2 = gen.START, "ac:v0:a", "0000000000000001", "0000000000000002"

    def put(task: str, instance: str, now: int, keep: int = 2) -> tuple[str, dict[str, Any]]:
        return (
            "a2a_task_put",
            {
                "task_id": task,
                "group_id": "g",
                "requester": a,
                "instance": instance,
                "msg_id": f"m-{task}",
                "now": now,
                "keep": keep,
            },
        )

    return [
        put("t1", i1, at),
        put("t2", i1, at),
        put("t3", i1, at),
        put("t9", i2, at),
        ("a2a_task", {"task_id": "t1"}),
        ("a2a_task", {"task_id": "t3"}),
        put("t2", i1, at + 1),
        put("t4", i1, at + 1, keep=1),
        ("a2a_task", {"task_id": "t9"}),
        ("a2a_seen_last", {}),
        ("a2a_seen_add", {"h": HASHES[0], "n": 1}),
        ("a2a_seen_add", {"h": HASHES[0], "n": 2}),
        ("a2a_seen_add", {"h": HASHES[1], "n": 3}),
        ("a2a_seen_last", {}),
        ("a2a_seen_has", {"h": HASHES[0]}),
        ("a2a_seen_prune", {"upto": 1}),
        ("a2a_seen_has", {"h": HASHES[0]}),
        ("a2a_seen_has", {"h": HASHES[1]}),
    ]


def _story(
    gen: Any, rng: random.Random, n: int, calls: list[tuple[str, dict[str, Any]]] | None = None
) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            steps, at = [], gen.START
            for k in range(n if calls is None else len(calls)):
                at += rng.choice([0, 1, 30])
                op, args = _call(rng, at, k + 1) if calls is None else calls[k]
                with store.tx():
                    got = _run(store, op, args)
                steps.append(
                    {"op": op, "args": args, "result": got, "digest": _digest(_tables(store))}
                )
            return {"steps": steps, "tables": _tables(store)}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7703)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The A2A adapter's task map and seen set as the Python store keeps them "
            "(a2a_task_put, a2a_task, a2a_seen_has, a2a_seen_last, a2a_seen_add, "
            "a2a_seen_prune): seeded runs on a copy of testdata/data-dir/daemon.sqlite3, each "
            "call with what it answered and a digest of the two tables after it."
        ),
        "runs": [_story(gen, rng, 300) for _ in range(3)] + [_story(gen, rng, 0, _scripted(gen))],
    }
