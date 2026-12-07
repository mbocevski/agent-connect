"""Vectors of the runtime-tasks.json file: the task bookkeeping as the Python
store keeps it (SPEC 9.3, 7.2): the requests this instance sent and which
task each granted, the requests it was asked and which task answered each,
and the human's decisions on held tasks (``record_request`` through
``answered_request``, and ``task_decision`` through ``forget_task``, in
``agentconnect.store``), for ``store::tasks`` (``runtime/tests/tasks_vectors.rs``).

``runs``: seeded runs of those calls on a copy of the data-directory
fixture, each call with its arguments, what it answered, and a digest of
the task tables after it, with the tables in full at the end.
"""

import hashlib
import json
import random
import shutil
import tempfile
from pathlib import Path
from typing import Any

from agentconnect.store import Store

FILE = "runtime-tasks.json"

TABLES = {
    "task_requests": "SELECT * FROM task_requests ORDER BY group_id, msg_id",
    "request_tasks": "SELECT * FROM request_tasks ORDER BY group_id, msg_id, responder",
    "answered_tasks": "SELECT * FROM answered_tasks ORDER BY group_id, task_id",
    "asked_requests": "SELECT * FROM asked_requests ORDER BY group_id, msg_id",
    "task_decisions": "SELECT * FROM task_decisions ORDER BY group_id, sender, task_id",
}
GROUPS = ["g", "h"]
PEOPLE = ["ac:v0:a", "ac:v0:b", "ac:v0:c"]
INSTANCES = ["0000000000000001", "0000000000000002"]
TASKS = ["t1", "t2", "t3", "t4"]
MSGS = [f"m{n}" for n in range(8)]
STATES = ["working", "input-required", "completed", "failed"]
DECISIONS = ["pending", "approved", "rejected"]


def _tables(store: Store) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored
    return {t: [list(r) for r in db.execute(q).fetchall()] for t, q in TABLES.items()}


def _digest(tables: dict[str, Any]) -> str:
    text = json.dumps(tables, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _maybe(rng: random.Random, values: list[str]) -> str | None:
    return rng.choice([None, *values])


def _call(rng: random.Random, at: int) -> tuple[str, dict[str, Any]]:
    g, m, t = rng.choice(GROUPS), rng.choice(MSGS), rng.choice(TASKS)
    who, inst, state = rng.choice(PEOPLE), rng.choice(INSTANCES), rng.choice(STATES)
    op = rng.choice(
        [
            "record_request",
            "record_request",
            "request_asks",
            "grant_task",
            "grant_task",
            "granting_request",
            "task_owner",
            "task_triggers",
            "task_entered",
            "record_answered",
            "touch_task",
            "record_asked",
            "record_asked",
            "task_requester",
            "answer_triggers",
            "answered_asked",
            "answered_asked",
            "answered_request",
            "task_decision",
            "task_state",
            "set_task_state",
            "forget_task",
        ]
    )
    refs = rng.sample(MSGS, rng.randint(0, 3))
    return op, {
        "record_request": {
            "group_id": g,
            "msg_id": m,
            "task_id": _maybe(rng, TASKS),
            "asked": rng.sample(PEOPLE + PEOPLE[:1], rng.randint(0, 4)),
            "instance": _maybe(rng, INSTANCES),
            "now": at,
        },
        "request_asks": {"group_id": g, "msg_id": m, "identity": who, "instance": inst},
        "grant_task": {
            "group_id": g,
            "refs": refs,
            "responder": who,
            "instance": inst,
            "task_id": t,
            "now": at,
        },
        "granting_request": {"group_id": g, "refs": refs, "responder": who, "task_id": t},
        "task_owner": {"group_id": g, "task_id": t},
        "task_triggers": {"group_id": g, "request": m, "responder": who, "state": state},
        "task_entered": {
            "group_id": g,
            "request": m,
            "responder": who,
            "state": state,
            "terminal": state in ("completed", "failed"),
        },
        "record_answered": {"group_id": g, "task_id": t, "msg_id": m, "now": at},
        "touch_task": {"group_id": g, "task_id": t, "now": at},
        "record_asked": {
            "group_id": g,
            "msg_id": m,
            "task_id": _maybe(rng, TASKS),
            "sender": who,
            "now": at,
        },
        "task_requester": {"group_id": g, "task_id": t},
        "answer_triggers": {"group_id": g, "msg_id": m, "task_id": t, "state": state},
        "answered_asked": {
            "group_id": g,
            "msg_id": m,
            "task_id": t,
            "state": _maybe(rng, STATES),
            "terminal": rng.random() < 0.3,  # noqa: PLR2004 - a test input's odds
        },
        "answered_request": {"group_id": g, "task_id": t},
        "task_decision": {"group_id": g, "sender": who, "task_id": t},
        "task_state": {"group_id": g, "sender": who, "task_id": t},
        "set_task_state": {
            "group_id": g,
            "sender": who,
            "task_id": t,
            "state": rng.choice(DECISIONS),
            "now": at,
        },
        "forget_task": {"group_id": g, "sender": who, "task_id": t},
    }[op]


def _run(store: Store, op: str, a: dict[str, Any]) -> Any:  # noqa: PLR0911 - one per call
    match op:
        case "record_request":
            return store.record_request(
                a["group_id"],
                a["msg_id"],
                task_id=a["task_id"],
                asked=a["asked"],
                instance=a["instance"],
                now=a["now"],
            )
        case "grant_task":
            return store.grant_task(
                a["group_id"],
                a["refs"],
                responder=a["responder"],
                instance=a["instance"],
                task_id=a["task_id"],
                now=a["now"],
            )
        case "task_entered":
            args = (a["group_id"], a["request"], a["responder"], a["state"])
            return store.task_entered(*args, terminal=a["terminal"])
        case "record_asked":
            return store.record_asked(
                a["group_id"], a["msg_id"], task_id=a["task_id"], sender=a["sender"], now=a["now"]
            )
        case "answered_asked":
            args = (a["group_id"], a["msg_id"], a["task_id"], a["state"])
            return store.answered_asked(*args, terminal=a["terminal"])
        case "task_decision":
            got = store.task_decision(a["group_id"], a["sender"], a["task_id"])
            return None if got is None else list(got)
        case "task_owner":
            got = store.task_owner(a["group_id"], a["task_id"])
            return None if got is None else list(got)
        case _:
            return getattr(store, op)(*a.values())


def _scripted(gen: Any) -> list[tuple[str, dict[str, Any]]]:
    """The edges a random run seldom reaches: a grant bound to the instance
    that answered first, a task that triggers once per state and stops once
    it ends, and a state entered twice."""
    at, a, i1, i2 = gen.START, "ac:v0:a", "0000000000000001", "0000000000000002"
    grant = {"group_id": "g", "refs": ["r1"], "responder": a, "task_id": "t1", "now": at}
    entered = {"group_id": "g", "request": "r1", "responder": a}
    return [
        (
            "record_request",
            {
                "group_id": "g",
                "msg_id": "r1",
                "task_id": None,
                "asked": [a],
                "instance": None,
                "now": at,
            },
        ),
        ("grant_task", {**grant, "instance": i1}),
        ("grant_task", {**grant, "instance": i1}),
        ("grant_task", {**grant, "instance": i2}),
        ("grant_task", {**grant, "instance": i1, "task_id": "t2"}),
        ("task_owner", {"group_id": "g", "task_id": "t1"}),
        ("task_triggers", {**entered, "state": "working"}),
        ("task_entered", {**entered, "state": "working", "terminal": False}),
        ("task_entered", {**entered, "state": "working", "terminal": False}),
        ("task_triggers", {**entered, "state": "working"}),
        ("task_triggers", {**entered, "state": "input-required"}),
        ("task_entered", {**entered, "state": "completed", "terminal": True}),
        ("task_triggers", {**entered, "state": "input-required"}),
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
                op, args = _call(rng, at) if calls is None else calls[k]
                with store.tx():
                    got = _run(store, op, args)
                steps.append(
                    {"op": op, "args": args, "result": got, "digest": _digest(_tables(store))}
                )
            return {"steps": steps, "tables": _tables(store)}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7401)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The task bookkeeping as the Python store keeps it (record_request through "
            "answered_request, task_decision through forget_task): seeded runs on a copy of "
            "testdata/data-dir/daemon.sqlite3, each call with what it answered and a digest of "
            "the task tables after it."
        ),
        "runs": [_story(gen, rng, 400) for _ in range(4)] + [_story(gen, rng, 0, _scripted(gen))],
    }
