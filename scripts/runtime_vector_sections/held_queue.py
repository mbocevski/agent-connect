"""Vectors of the runtime-held-queue.json file: what the held queue answers on
a message ``require_approval`` asks it to hold (``SafetyPolicy._hold``, SPEC
10.2 and 9.3): a peer's task decided on its first update, later updates
dropped or held behind it, an approved task let through until its window
passes or it ends, and the caps per sender instance, per identity, per byte
share and per group, in each direction. For the node's held queue
(``runtime/tests/held_queue_vectors.rs``).

``runs``: seeded runs on a copy of the data-directory fixture. A ``hold``
step is one ``_hold`` call with its settings, what it answered (a decision
as ``[verdict, reason]``, or ``None``) and a digest of the ``held`` and
``task_decisions`` tables after it. A hold answered ``hold_for_approval`` is
followed by the ``add_held`` the engine makes. ``decide`` is the human's
decision on a task (``SafetyPolicy.decide_task``), ``release`` a held item
leaving the queue (``set_held_status``). The tables are in full at the end.
After the seeded runs, one scripted run reaches the task window's edges, and
one run each carries a case of the Python's held-queue regression tests
(``daemon/tests/test_policy_regressions.py``), the rows they start from
seeded as ``add_held`` steps. Last, two runs fill a sender's byte share and
the group's held bytes exactly, then go one byte over, and one holds a
trigger behind its task's pending first update. Each run has a ``name``:
``seeded_<n>``, ``task_window``, or its case's (``full_count``,
``share_edge`` and so on), for a reference to name it.
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

import hashlib
import json
import random
import shutil
import tempfile
from pathlib import Path
from typing import Any, cast

from agentconnect.clock import FakeClock, unix_seconds
from agentconnect.policy import SafetyPolicy, Settings, task_of
from agentconnect.store import Store

FILE = "runtime-held-queue.json"

TABLES = {
    "held": (
        "SELECT hold_id, group_id, direction, sender, instance, msg_id, kind, size, "
        "task_id, status, created_at, expires_at FROM held ORDER BY hold_id"
    ),
    "task_decisions": "SELECT * FROM task_decisions ORDER BY group_id, sender, task_id",
}
GROUPS = ["g", "h"]
PEOPLE = ["ac:v0:a", "ac:v0:b", "ac:v0:c"]
INSTANCES = ["0000000000000001", "0000000000000002"]
TASKS = ["t1", "t2", "t3"]
STATES = [
    "TASK_STATE_WORKING",
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
]
#: Small caps, so the runs reach every one of them.
KNOBS = [
    {},
    {"max_held_per_sender": 2, "max_held_per_group": 4},
    {"max_held_per_sender": 3, "max_held_bytes": 2048, "max_held_bytes_per_sender": 1024},
    {"task_approval_window_secs": 60, "max_held_per_group": 3},
]
#: Few enough seeded runs and steps to keep the file small: they still reach
#: every answer in each direction, and with the scripted runs they catch
#: every change to the held queue's code that twice as many runs caught.
SEEDED_RUNS, SEEDED_STEPS = 2, 150


def _tables(store: Store) -> dict[str, Any]:
    db = store._db  # the vectors read the rows as stored
    return {t: [list(r) for r in db.execute(q).fetchall()] for t, q in TABLES.items()}


def _digest(tables: dict[str, Any]) -> str:
    text = json.dumps(tables, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _inner(rng: random.Random) -> dict[str, Any]:
    kind = rng.choice(["a2a.message", "a2a.task_status", "a2a.task_status", "a2a.task_artifact"])
    if kind == "a2a.message":
        return {"kind": kind, "body": {"parts": [{"text": "hi"}]}}
    body: dict[str, Any] = {"taskId": rng.choice([*TASKS, "", 7])}
    if kind == "a2a.task_status":
        body["status"] = {"state": rng.choice(STATES)}
    return {"kind": kind, "body": body}


def _hold_args(rng: random.Random) -> dict[str, Any]:
    return {
        "group_id": rng.choice(GROUPS),
        "sender": rng.choice(PEOPLE),
        "instance": rng.choice(INSTANCES),
        "inner": _inner(rng),
        "size": rng.choice([10, 300, 700, 1500]),
        "trigger": rng.random() < 0.3,
        "direction": rng.choice(["in", "in", "in", "out"]),
        "knobs": rng.choice(KNOBS),
    }


def _decision(got: Any) -> list[str] | None:
    return None if got is None else [str(got.verdict.value), got.reason]


def _scripted() -> list[tuple[int, str, dict[str, Any]]]:
    """The edges a random run seldom reaches, each step as (seconds to
    advance, op, args): an approved task's update one second before its
    window ends and on its end; a rejected one's the same; a pending task's
    later update, then a trigger held behind it; and an approved task that
    ends, forgotten."""
    knobs = {"task_approval_window_secs": 60}
    a, i = "ac:v0:a", "0000000000000001"

    def update(task: str, state: str = "TASK_STATE_WORKING") -> dict[str, Any]:
        body = {"taskId": task, "status": {"state": state}}
        return {"kind": "a2a.task_status", "body": body}

    def hold(task: str, *, trigger: bool = False, state: str = "TASK_STATE_WORKING") -> Any:
        return {
            "group_id": "g",
            "sender": a,
            "instance": i,
            "inner": update(task, state),
            "size": 10,
            "trigger": trigger,
            "direction": "in",
            "knobs": knobs,
        }

    def decide(task: str, *, approved: bool) -> dict[str, Any]:
        return {"group_id": "g", "sender": a, "task_id": task, "approved": approved}

    return [
        (0, "decide", decide("t1", approved=True)),
        (59, "hold", hold("t1")),
        (1, "hold", hold("t1")),
        (0, "decide", decide("t2", approved=False)),
        (59, "hold", hold("t2")),
        (1, "hold", hold("t2")),
        (0, "hold", hold("t3")),
        (0, "hold", hold("t3")),
        (0, "hold", hold("t3", trigger=True)),
        (0, "decide", decide("t4", approved=True)),
        (0, "hold", hold("t4", state="TASK_STATE_COMPLETED")),
        (0, "hold", hold("t4")),
    ]


Step = tuple[int, str, dict[str, Any]]
OWNER = "ac:v0:owner"


def _message_hold(
    sender: str, instance: str, size: int, knobs: dict[str, Any], *, direction: str = "in"
) -> dict[str, Any]:
    return {
        "group_id": "g",
        "sender": sender,
        "instance": instance,
        "inner": {"kind": "a2a.message", "body": {"parts": [{"text": "x"}]}},
        "size": size,
        "trigger": False,
        "direction": direction,
        "knobs": knobs,
    }


def _seed(sender: str, instance: str, size: int, direction: str = "in") -> Step:
    return (
        0,
        "add",
        {"sender": sender, "instance": instance, "size": size, "direction": direction},
    )


def _regressions() -> dict[str, list[Step]]:
    """The cases of the Python's held-queue regression tests
    (``daemon/tests/test_policy_regressions.py``) at the queue's own level,
    each a run: a full count queue never charges a sender holding nothing;
    five identities filling the group's 100 leave an honest sender
    ``hold_queue_full``; forty one-byte holds shrink the byte share below a
    first message, which is still held; the global byte cap drops a first
    message as ``hold_queue_full``; two identities filling the held bytes
    over three minutes are charged past their share; the byte share shrinks
    as more senders wait; one identity's five instances share its cap; one
    hold per task, its later updates ``task_pending``; every outbound task
    update held, whatever the human decided on the task; and the
    per-sender, per-group and byte caps each reached."""
    tiny = {"max_held_bytes": 1024, "max_held_bytes_per_sender": 1024}
    mallory, alice = "ac:v0:mallory", "ac:v0:alice"
    full_count = [
        _seed("ac:v0:c0", "c0", 10),
        _seed("ac:v0:c1", "c1", 10),
        (0, "hold", _message_hold("ac:v0:late", "late", 10, {"max_held_per_group": 2})),
    ]
    full_share = [_seed(f"ac:v0:h{who}", f"h{who}", 10) for who in range(5) for _ in range(20)] + [
        (0, "hold", _message_hold(alice, "a1", 10, {})),
        (0, "hold", _message_hold("ac:v0:h0", "h0-2", 10, {})),
        (0, "hold", _message_hold(OWNER, "own", 10, {}, direction="out")),
    ]
    tiny_share = [_seed(f"ac:v0:w{who}", f"w{who}", 1) for who in range(40)] + [
        (0, "hold", _message_hold(mallory, "m1", 500, tiny)),
        (0, "hold", _message_hold(mallory, "m1", 500, tiny)),
    ]
    byte_cap = [
        _seed("ac:v0:other", "o1", 900),
        (0, "hold", _message_hold(mallory, "m1", 500, tiny)),
    ]
    big = 250_100
    two_fill: list[Step] = []
    for minute in range(3):
        for who in ("ac:v0:m1", "ac:v0:m2"):
            two_fill += [
                (
                    61 if minute and who.endswith("m1") and n == 0 else 0,
                    "hold",
                    _message_hold(who, who + "/i1", big, {}),
                )
                for n in range(17 if minute == 0 else 5)
            ]
    shrinks_knobs = {"max_held_bytes": 2048, "max_held_bytes_per_sender": 2048}
    shrinks = [
        _seed("ac:v0:other", "o1", 100),
        _seed(mallory, "m1", 100),
        (0, "hold", _message_hold(mallory, "m1", 1200, shrinks_knobs)),
        (0, "hold", _message_hold(mallory, "m1", 900, shrinks_knobs)),
    ]
    replicas = [
        (61 if i == 0 else 0, "hold", _message_hold(mallory, f"m/i{r}", 10, {}))
        for r in range(5)
        for i in range(20)
    ]

    def update(task: str) -> dict[str, Any]:
        return {"kind": "a2a.task_status", "body": {"taskId": task, "status": {"state": "w"}}}

    def task_hold(task: str, direction: str = "in", sender: str = alice) -> dict[str, Any]:
        hold = _message_hold(sender, sender + "/i1", 10, {})
        return {**hold, "inner": update(task), "direction": direction}

    # Each task its own sender's, so the caps don't stand in for the rule.
    per_task = [
        (0, "hold", task_hold(f"t{t}", sender=f"ac:v0:s{t}")) for _ in range(10) for t in range(30)
    ]
    outbound = [
        (0, "hold", task_hold("mine", "out")),
        (0, "hold", task_hold("mine", "out")),
        (0, "decide", {"group_id": "g", "sender": alice, "task_id": "mine", "approved": True}),
        (0, "hold", task_hold("mine", "out")),
    ]
    caps = {"max_held_per_sender": 2, "max_held_per_group": 3, "max_held_bytes": 2048}
    every_cap = [
        _seed(mallory, "m/i1", 10),
        _seed(mallory, "m/i1", 10),
        (0, "hold", _message_hold(mallory, "m/i1", 10, caps)),
        (0, "hold", _message_hold(mallory, "m/i2", 10, caps)),
        (0, "hold", _message_hold("ac:v0:other", "o/i1", 100, caps)),
        (0, "hold", _message_hold("ac:v0:third", "t/i1", 10, caps)),
        (0, "hold", _message_hold("ac:v0:fourth", "f/i1", 2000, caps)),
    ]
    return {
        "full_count": full_count,
        "full_share": full_share,
        "tiny_share": tiny_share,
        "byte_cap": byte_cap,
        "two_fill": two_fill,
        "shrinks": shrinks,
        "replicas": replicas,
        "per_task": per_task,
        "outbound": outbound,
        "every_cap": every_cap,
    }


def _edges() -> dict[str, list[Step]]:
    """Edges the seeded runs reach only by chance. The byte caps compared
    strictly, as the Python's ``>`` does: a hold that fills a sender's byte
    share, or the group's held bytes, exactly is held, and one byte more is
    dropped (``hold_overflow`` for the sender over its share,
    ``hold_queue_full`` for a newcomer to a full queue). And a trigger held
    behind its task's pending first update, which keeps the task pending
    from that first update's time."""
    mallory = "ac:v0:mallory"
    share = {"max_held_bytes": 2048, "max_held_bytes_per_sender": 1024}
    share_edge = [
        _seed(mallory, "m1", 424),
        (0, "hold", _message_hold(mallory, "m1", 600, share)),
        (0, "hold", _message_hold(mallory, "m1", 1, share)),
    ]
    full = {"max_held_bytes": 1024, "max_held_bytes_per_sender": 1024}
    bytes_edge = [
        _seed("ac:v0:other", "o1", 424),
        (0, "hold", _message_hold(mallory, "m1", 600, full)),
        (0, "hold", _message_hold("ac:v0:late", "late", 1, full)),
    ]
    first = {"kind": "a2a.task_status", "body": {"taskId": "t1", "status": {"state": "w"}}}
    update = _message_hold("ac:v0:alice", "a1", 10, {})
    trigger_behind = [
        (0, "hold", {**update, "inner": first}),
        (30, "hold", {**update, "inner": first, "trigger": True}),
    ]
    return {
        "share_edge": share_edge,
        "bytes_edge": bytes_edge,
        "trigger_behind": trigger_behind,
    }


def _seeded(store: Store, k: int, given: dict[str, Any], now: int) -> dict[str, Any]:
    """A held row the scenario starts from, as the Python regression tests
    seed it: its ``add_held`` step."""
    row = {
        **given,
        "hold_id": f"s{k}",
        "group_id": "g",
        "msg_id": f"s{k}",
        "kind": "a2a.message",
        "task_id": None,
        "created_at": now,
        "expires_at": now + 3600,
    }
    with store.tx():
        store.add_held(row)
    return {"op": "add_held", "args": row, "result": None}


def _story(
    gen: Any,
    rng: random.Random,
    n: int,
    script: list[Step] | None = None,
) -> dict[str, Any]:
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(Path(gen.ROOT) / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        clock = FakeClock()  # starts at gen.START
        policy = SafetyPolicy(Settings(), store, clock)
        try:
            steps: list[dict[str, Any]] = []
            held: list[str] = []
            for k in range(n if script is None else len(script)):
                if script is None:
                    clock.advance(rng.choice([0, 1, 30, 120]))
                    roll, given = rng.random(), cast("dict[str, Any] | None", None)
                else:
                    advance, op, given = script[k]
                    clock.advance(advance)
                    roll = {"decide": 0.0, "hold": 1.0, "add": -1.0}[op]
                now = unix_seconds(clock)
                if roll < 0:
                    steps.append(_seeded(store, k, cast("dict[str, Any]", given), now))
                elif roll < 0.15:
                    args: dict[str, Any] = given or {
                        "group_id": rng.choice(GROUPS),
                        "sender": rng.choice(PEOPLE),
                        "task_id": rng.choice(TASKS),
                        "approved": rng.random() < 0.5,
                    }
                    args |= {"now": now}
                    with store.tx():
                        policy.decide_task(
                            args["group_id"],
                            args["sender"],
                            args["task_id"],
                            approved=args["approved"],
                        )
                    steps.append({"op": "decide", "args": args, "result": None})
                elif roll < 0.45 and held:
                    args = {
                        "hold_id": rng.choice(held),
                        "status": rng.choice(["approved", "rejected", "expired"]),
                    }
                    with store.tx():
                        got = store.set_held_status(args["hold_id"], args["status"])
                    steps.append({"op": "release", "args": args, "result": got})
                else:
                    args = cast("dict[str, Any]", {**(given or _hold_args(rng)), "now": now})
                    settings = Settings().merged(args["knobs"])
                    with store.tx():
                        got = policy._hold(
                            args["group_id"],
                            sender=args["sender"],
                            instance=args["instance"],
                            inner=args["inner"],
                            size=args["size"],
                            settings=settings,
                            direction=args["direction"],
                            trigger=args["trigger"],
                        )
                    steps.append({"op": "hold", "args": args, "result": _decision(got)})
                    steps[-1]["digest"] = _digest(_tables(store))
                    if got is not None and got.verdict == "hold_for_approval":
                        row = {
                            "hold_id": f"h{k}",
                            "group_id": args["group_id"],
                            "direction": args["direction"],
                            "sender": args["sender"],
                            "instance": args["instance"],
                            "msg_id": f"m{k}",
                            "kind": args["inner"]["kind"],
                            "size": args["size"],
                            "task_id": task_of(args["inner"]),
                            "created_at": now,
                            "expires_at": now + 3600,
                        }
                        with store.tx():
                            store.add_held(row)
                        held.append(row["hold_id"])
                        steps.append({"op": "add_held", "args": row, "result": None})
                steps[-1]["digest"] = _digest(_tables(store))
            return {"steps": steps, "tables": _tables(store)}
        finally:
            store.close()


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 7709)  # noqa: S311 - test vectors, not secrets
    return {
        "about": (
            "The held queue's answer on a message require_approval asks it to hold "
            "(SafetyPolicy._hold): seeded runs on a copy of testdata/data-dir/daemon.sqlite3, "
            "each hold with its settings and answer, the human's task decisions and held items "
            "leaving the queue, with a digest of the held and task_decisions tables after each."
        ),
        "runs": [
            {"name": f"seeded_{n + 1}", **_story(gen, rng, SEEDED_STEPS)}
            for n in range(SEEDED_RUNS)
        ]
        + [{"name": "task_window", **_story(gen, rng, 0, _scripted())}]
        + [
            {"name": name, **_story(gen, rng, 0, script)}
            for name, script in (_regressions() | _edges()).items()
        ],
    }
