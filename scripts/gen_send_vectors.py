"""Write the send vectors: what the Python runtime's send path answers for a
fixed set of inputs, so the Rust runtime (ADR-011, phase 2b) can be checked
against them.

* ``testdata/runtime-outbox.json``: the store's outbox (``agentconnect.store``),
  call by call on a copy of the data-directory fixture, with the rows as
  stored (``runtime/tests/outbox_vectors.rs``).
* ``testdata/runtime-outbox-schedule.json``: which outbox row goes next and
  when, through the engine's own methods (``Engine._next_row``,
  ``_app_messages_held``, ``_postpone``, ``_refused_for_now``,
  ``_pause_outbox``, ``_outbox_idle``) over a stand-in engine and a real store
  (``runtime/tests/outbox_schedule_vectors.rs``).
* ``testdata/runtime-send-app.json``: sealing and sending an application
  message's row, through the engine's own methods (``Engine._run_app``,
  ``_cadence_update``, ``_sas_unsealable``, ``_refused_for_now``) over a
  recording stand-in engine: every call it makes, in order, with what it
  passed and was answered, and how the run ended
  (``runtime/tests/send_app_vectors.rs``).
* ``testdata/runtime-send-commit.json``: building, sending and confirming a
  commit's row, through the engine's own methods (``Engine._run_commit``,
  ``_build_commit``, ``_discard_refused``, ``_count_missing_winner``,
  ``_own_commit_landed``, ``_confirm_own``, ``_commit_followups`` and the
  rest) over a recording stand-in engine
  (``runtime/tests/send_commit_vectors.rs``).
* ``testdata/runtime-send-frame.json``: sending a relay request queued as a
  frame, through the engine's own ``_run_frame``, ``_release_refused`` and
  ``_refused_for_now`` over a recording stand-in engine
  (``runtime/tests/send_frame_vectors.rs``).
* ``testdata/runtime-outbox-worker.json``: the outbox worker's turns, through
  the engine's own ``_outbox``, ``_run_row`` and ``_row_failed`` over a
  recording stand-in engine (``runtime/tests/outbox_worker_vectors.rs``).

``daemon/tests/test_send_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_send_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import Any, override

ROOT = Path(__file__).resolve().parents[1]
OUTBOX_OUT = ROOT / "testdata" / "runtime-outbox.json"
SCHEDULE_OUT = ROOT / "testdata" / "runtime-outbox-schedule.json"
SEND_APP_OUT = ROOT / "testdata" / "runtime-send-app.json"
SEND_COMMIT_OUT = ROOT / "testdata" / "runtime-send-commit.json"
SEND_FRAME_OUT = ROOT / "testdata" / "runtime-send-frame.json"
WORKER_OUT = ROOT / "testdata" / "runtime-outbox-worker.json"
QUEUE_OUT = ROOT / "testdata" / "runtime-queue-message.json"
SEED = 2026_12_05
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"  # the data-directory fixture's group (testdata/data-dir.json)
OTHER_GROUP = "g2AAAAAAAAAAAAAAAAAAAA"
BAD_GROUP = "g4"


# -- the store's outbox ---------------------------------------------------------

OUTBOX_KINDS = ("app", "commit", "proposal", "frame")
OUTBOX_STATES = ("queued", "done", "failed")
FRAME_TYPES = ("group.create", "group.delete", "join", "invite.consume", "knock", "send")
# Weighted: the Adds and removals the store's own queries look for come up more.
INTENTS = (
    *("add", "knock_add", "remove") * 2,
    *("remove_instances", "update", "policy"),
)
IDENTITIES = ("ac:v0:alice", "ac:v0:bob")
REQUESTS = ("r1", "r2", "r3")


def _msg_id(rng: random.Random) -> Any:
    """A message id, now and then one the store must take as it is: empty,
    a number, or missing (``None``)."""
    roll = rng.random()
    if roll < 0.05:
        return ""
    if roll < 0.08:
        return rng.choice([0, 7])
    if roll < 0.12:
        return None
    return f"m{rng.randint(0, 30)}"


def _group_ref(rng: random.Random) -> Any:
    """A group id inside a frame, now and then one of another JSON type, as
    the lanes read it."""
    roll = rng.random()
    if roll < 0.4:
        return rng.choice([5, 1.5, 1e20, True, ["x"], {"g": 1}])
    return rng.choice([GROUP, OTHER_GROUP, "g3"])


def _intent(rng: random.Random) -> dict[str, Any]:
    intent: dict[str, Any] = {"type": rng.choice(INTENTS)}
    if rng.random() < 0.7:
        intent["request_id"] = rng.choice(REQUESTS)
    if rng.random() < 0.9:
        intent["identity"] = rng.choice(IDENTITIES)
    return intent


def _payload(rng: random.Random, kind: str) -> dict[str, Any]:
    """A payload as the engine queues one of ``kind``, with fields left out,
    repeated or of the wrong type now and then."""
    payload: dict[str, Any] = {}
    msg_id = _msg_id(rng)
    if msg_id is not None:
        payload["msg_id"] = msg_id
    if kind == "app":
        payload["inner"] = {"parts": [{"kind": "text", "text": f"hello {rng.randint(0, 9)}"}]}
        if rng.random() < 0.2:
            payload["sas"] = {"run": f"run{rng.randint(0, 3)}"}
        if rng.random() < 0.1:
            payload["floor"] = True
    elif kind == "commit":
        payload["intent"] = _intent(rng)
    elif kind == "frame":
        frame: dict[str, Any] = {}
        if rng.random() < 0.9:
            frame["t"] = rng.choice(FRAME_TYPES)
        if rng.random() < 0.4:
            frame["group_id"] = _group_ref(rng)
        if rng.random() < 0.3:
            frame["env"] = {"group_id": _group_ref(rng), "msg_id": _msg_id(rng)}
        payload["frame"] = frame if rng.random() < 0.95 else "frame"
    if kind != "frame" and rng.random() < 0.4:
        env_msg = _msg_id(rng)
        env: Any = {"ct": "AAAA", "epoch": rng.randint(0, 5)}
        if env_msg is not None:
            env["msg_id"] = env_msg
        payload["env"] = env if rng.random() < 0.9 else "env"
    return payload


def _outbox_tables(store: Any) -> list[list[Any]]:
    db = store._db  # the vectors read the rows as stored
    return [list(row) for row in db.execute("SELECT * FROM outbox ORDER BY seq")]


def _outbox_row(row: Any) -> Any:
    if row is None:
        return None
    return {
        "seq": row.seq,
        "kind": row.kind,
        "group_id": row.group_id,
        "payload": json.dumps(row.payload),
        "state": row.state,
    }


def _outbox_op(rng: random.Random, store: Any, now: int) -> dict[str, Any]:
    """One store call on the outbox, with random arguments, and what it
    answered (or the name of the error it raised)."""
    seqs = [s for (s,) in store._db.execute("SELECT seq FROM outbox")] or [0]
    seq = rng.choice([*seqs, max(seqs) + 1])
    op = rng.choice(
        ["enqueue"] * 6
        + ["update"] * 3
        + ["queued_removals", "knock_add_built", "fail_queued_add", "lanes"]
        + [
            "next",
            "lanes",
            "row",
            "outbox",
            "state_of",
            "fail_queued_add",
            "knock_add_built",
            "drop_queued_sas",
            "queued_removals",
        ]
    )
    args: dict[str, Any]
    if op == "enqueue":
        kind = rng.choice([*OUTBOX_KINDS, "commit", "frame"])
        group = rng.choice([GROUP, OTHER_GROUP, None]) if kind != "frame" else None
        payload = _payload(rng, kind)
        if kind == "commit" and rng.random() < 0.05:
            # A commit with no intent, or one that isn't an object: kept
            # apart, so only the removals asked of its group fail on it.
            group = BAD_GROUP
            payload.pop("intent") if rng.random() < 0.5 else payload.update(intent="x")
        args = {"kind": kind, "group_id": group, "payload": json.dumps(payload), "now": now}
        call: Any = lambda: store.enqueue(kind, group, payload, now)  # noqa: E731
    elif op == "update":
        kinds = [k for (k,) in store._db.execute("SELECT kind FROM outbox WHERE seq = ?", (seq,))]
        new = _payload(rng, (kinds or ["app"])[0]) if rng.random() < 0.5 else None
        state = rng.choice([*OUTBOX_STATES, None]) if new is not None else rng.choice(OUTBOX_STATES)
        args = {"seq": seq, "payload": None if new is None else json.dumps(new), "state": state}
        call = lambda: store.update_outbox(seq, payload=new, state=state)  # noqa: E731
    elif op == "next":
        args, call = {}, lambda: _outbox_row(store.next_outbox())
    elif op == "lanes":
        args, call = {}, lambda: [list(lane) for lane in store.outbox_lanes()]
    elif op == "row":
        args, call = {"seq": seq}, lambda: _outbox_row(store.outbox_row(seq))
    elif op == "outbox":
        state = rng.choice(OUTBOX_STATES)
        args, call = {"state": state}, lambda: [_outbox_row(r) for r in store.outbox(state)]
    elif op == "state_of":
        msg_id = f"m{rng.randint(0, 30)}" if rng.random() < 0.9 else rng.choice(["", "0", "7"])
        args, call = {"msg_id": msg_id}, lambda: store.outbox_state_of(msg_id)
    elif op in ("fail_queued_add", "knock_add_built"):
        request = rng.choice(REQUESTS)
        method = getattr(store, op)
        args, call = {"request_id": request}, lambda: method(request)
    elif op == "drop_queued_sas":
        args, call = {}, store.drop_queued_sas
    else:
        group = rng.choice([GROUP, OTHER_GROUP] * 5 + [BAD_GROUP])
        identity = rng.choice(IDENTITIES)
        args = {"group_id": group, "identity": identity}
        call = lambda: [_outbox_row(r) for r in store.queued_removals(group, identity)]  # noqa: E731
    return _answer(op, args, call)


def _answer(op: str, args: dict[str, Any], call: Any) -> dict[str, Any]:
    try:
        return {"op": op, "args": args, "result": call()}
    except Exception as e:
        return {"op": op, "args": args, "error": type(e).__name__}


def _scripted(store: Any, now: int) -> list[dict[str, Any]]:
    """Calls whose rarer answers the random ones may miss: a built and an
    unbuilt Add of each kind, a ceremony message dropped, a removal found,
    and an answered row's payload scrubbed down to each id it may keep."""
    steps: list[dict[str, Any]] = []

    def enqueue(kind: str, group: str | None, payload: dict[str, Any]) -> None:
        args = {"kind": kind, "group_id": group, "payload": json.dumps(payload), "now": now}
        steps.append(_answer("enqueue", args, lambda: store.enqueue(kind, group, payload, now)))

    def ask(op: str, args: dict[str, Any], call: Any) -> None:
        steps.append(_answer(op, args, call))

    env = {"ct": "AAAA", "epoch": 1, "msg_id": "e1"}
    enqueue("commit", GROUP, {"intent": {"type": "knock_add", "request_id": "k1"}, "env": env})
    enqueue("commit", GROUP, {"intent": {"type": "knock_add", "request_id": "k2"}})
    enqueue("commit", GROUP, {"intent": {"type": "add", "request_id": "k3"}, "env": env})
    enqueue("commit", GROUP, {"intent": {"type": "add", "request_id": "k4"}})
    for request in ("k1", "k2", "k3", "k4"):
        ask("knock_add_built", {"request_id": request}, lambda r=request: store.knock_add_built(r))
        ask("fail_queued_add", {"request_id": request}, lambda r=request: store.fail_queued_add(r))
    enqueue("app", GROUP, {"msg_id": "s1", "sas": {"run": "x"}, "inner": {"parts": []}})
    enqueue("app", GROUP, {"msg_id": "s2", "sas": None})
    enqueue("app", GROUP, {"msg_id": "s3"})
    ask("drop_queued_sas", {}, store.drop_queued_sas)
    enqueue("commit", GROUP, {"intent": {"type": "remove_instances", "identity": IDENTITIES[0]}})
    ask(
        "queued_removals",
        {"group_id": GROUP, "identity": IDENTITIES[0]},
        lambda: [_outbox_row(r) for r in store.queued_removals(GROUP, IDENTITIES[0])],
    )
    odd: list[Any] = [5, 1.5, 1e20, 1e-05, 1e16, 2.5e-300, True, ["x"], {"g": 1}]
    for ref in odd:
        enqueue("frame", None, {"frame": {"t": "group.create", "group_id": ref}})
        enqueue("frame", None, {"frame": {"t": "send", "env": {"group_id": ref}}})
    ask("lanes", {}, lambda: [list(lane) for lane in store.outbox_lanes()])
    kept = [
        {"msg_id": "a", "env": {"msg_id": "b"}, "frame": {"t": "join", "x": 1}},
        {"msg_id": "", "env": {"msg_id": ""}},
        {"msg_id": 0, "env": {"msg_id": None}},
        {"msg_id": [], "env": "e"},
        {"msg_id": {}, "env": {"msg_id": 3}, "frame": {"x": 1}},
        {"env": {"msg_id": False}, "frame": "join"},
        {"msg_id": 0.0, "env": {"msg_id": True}, "frame": {"t": None}},
        {"msg_id": -0.0, "env": {"msg_id": "n"}},
        {"msg_id": False, "env": {}},
        {"msg_id": None, "env": {"msg_id": "c"}},
    ]
    for payload in kept:
        enqueue("frame", None, payload)
        seq = int(store._db.execute("SELECT max(seq) FROM outbox").fetchone()[0])
        state = "done" if len(steps) % 2 else "failed"
        given = payload if len(steps) % 3 else None
        args = {"seq": seq, "payload": None if given is None else json.dumps(given), "state": state}
        ask("update", args, lambda s=seq, p=given, st=state: store.update_outbox(s, p, st))
        ask("row", {"seq": seq}, lambda s=seq: _outbox_row(store.outbox_row(s)))
    # A row that isn't there: none, never an error.
    ask("row", {"seq": 9999}, lambda: _outbox_row(store.outbox_row(9999)))
    return steps


def outbox_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s outbox calls on a copy of the data-directory
    fixture, for ``testdata/runtime-outbox.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            steps.extend(_scripted(store, START))
            for i in range(400):
                step = _outbox_op(rng, store, START + i)
                if i % 50 == 49:
                    step["tables"] = _outbox_tables(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _outbox_tables(store)})
        finally:
            store.close()
    return {"steps": steps}


# -- which row goes next ----------------------------------------------------------

SCHEDULE_GROUPS = (GROUP, OTHER_GROUP, "g3")
REFUSALS = ("internal", "internal", "internal", "rate_limited", "storage_full", "over_budget")


class _Units(random.Random):
    """A seeded source whose draws are kept, so the Rust side's jitter
    takes the same ones: the backoffs' ``uniform(a, b)`` is ``a + (b - a)
    * random()``."""

    def __init__(self, seed: int) -> None:
        super().__init__(seed)
        self.drawn: list[float] = []
        self.forced: list[float] = []

    @override
    def random(self) -> float:
        unit = self.forced.pop(0) if self.forced else super().random()
        self.drawn.append(unit)
        return unit


class _Clock:
    def __init__(self, millis: int) -> None:
        self.millis = millis
        self.slept: list[float] = []

    def unix_millis(self) -> int:
        return self.millis

    async def sleep_until(self, unix: float, *, deadline: bool = False) -> None:
        del deadline
        self.slept.append(unix)


class _Wake:
    """``_outbox_wake``: nothing new is queued while the idle wait is asked."""

    def __init__(self) -> None:
        self.waited = False

    async def wait(self) -> None:
        self.waited = True

    def clear(self) -> None:
        pass


def _holds(row: Any) -> bool:
    """The stand-in freshness: a stale group holds its application
    messages, ceremony messages excepted."""
    return bool(row.kind == "app" and row.payload.get("sas") is None)


def _engine(store: Any, clock: _Clock, units: _Units, stale: set[str], leaves: set[str]) -> Any:
    """A stand-in engine with the state the outbox's scheduling uses, and
    the real methods bound to it. ``leaves`` are the groups whose core holds
    a leave no commit has taken in."""
    from agentconnect.backoff import Backoff  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415

    e = types.SimpleNamespace(
        clock=clock,
        store=store,
        options=types.SimpleNamespace(backoff_rng=units),
        link=types.SimpleNamespace(connections=0),
        freshness=types.SimpleNamespace(
            is_stale=lambda g: g.group_id in stale, holds=lambda row, _g: _holds(row)
        ),
        _caught_up=0,
        _throttled_until=0.0,
        _throttle=Backoff(base=1.0, cap=60.0, rng=units),
        _postponed={},
        _refusals={},
        _app_gate=(0, 0.0),
        _app_gate_ends=0.0,
        _awaiting={},
        leaves=leaves,
        _awaits_commit=lambda group_id: group_id in leaves,
        _outbox_wake=_Wake(),
        _pulse=lambda: None,
    )
    e._app_messages_held = types.MethodType(Engine._app_messages_held, e)
    e._postpone = types.MethodType(Engine._postpone, e)
    return e


def _state(e: Any) -> dict[str, Any]:
    awaiting = [[group, at] for group, at in sorted(e._awaiting.items())]
    return {
        **({"awaiting": awaiting} if awaiting else {}),
        "postponed": [[seq, w.at] for seq, w in sorted(e._postponed.items())],
        "refusals": [[seq, n] for seq, n in sorted(e._refusals.items())],
        "throttled_until": e._throttled_until,
        "app_gate": list(e._app_gate),
        "app_gate_ends": e._app_gate_ends,
    }


def _pick(rng: random.Random, e: Any, last: list[int]) -> tuple[str, dict[str, Any]]:
    """A random step and its arguments."""
    queued = [r.seq for r in e.store.outbox()]
    op = rng.choice(
        ["enqueue"] * 5
        + ["next"] * 8
        + ["tick"] * 4
        + ["postpone"] * 3
        + ["refused"] * 2
        + ["finish"] * 3
        + ["connect", "caught_up", "stale", "pause", "due"]
    )
    if op == "enqueue":
        kind = rng.choice(["app", "app", "commit", "proposal", "frame"])
        group = None if kind == "frame" else rng.choice(SCHEDULE_GROUPS)
        payload: dict[str, Any] = {"msg_id": f"m{rng.randint(0, 99)}"}
        if kind == "app" and rng.random() < 0.15:
            payload["sas"] = {"run": "r"}
        if kind == "frame":
            payload["frame"] = {"t": "join"}
            if rng.random() < 0.4:
                payload["frame"]["group_id"] = rng.choice(SCHEDULE_GROUPS)
        return op, {"kind": kind, "group_id": group, "payload": payload}
    if op == "tick":
        return op, {"millis": rng.choice([0, 1, 250, 999, 1000, 1500, 4000, 30_000, 61_000])}
    if op in ("postpone", "refused", "finish"):
        pool = (last[-1:] if last and rng.random() < 0.7 else []) or queued
        args: dict[str, Any] = {"seq": rng.choice(pool) if pool else 0}
        if op == "refused":
            args["code"] = rng.choice(REFUSALS)
        if op == "finish":
            args["done"] = rng.random() < 0.6
        return op, args
    if op == "stale":
        return op, {"groups": [g for g in SCHEDULE_GROUPS if rng.random() < 0.3]}
    return op, {}


def _pick_leaves(rng: random.Random, e: Any, last: list[int]) -> tuple[str, dict[str, Any]]:
    """A random step, a third of them about leaves that wait for a commit."""
    if rng.random() > 0.35:
        return _pick(rng, e, last)
    op = rng.choice(["await", "await", "leaves", "enqueue"])
    group = rng.choice(SCHEDULE_GROUPS)
    if op == "await":
        return op, {"group_id": group}
    if op == "leaves":
        return op, {"groups": [g for g in SCHEDULE_GROUPS if rng.random() < 0.6]}
    payload: dict[str, Any] = {"msg_id": f"m{rng.randint(0, 99)}"}
    payload |= rng.choice([{"env": {"v": 0}}, {"sas": None}, {"sas": {"run": "r"}}])
    return op, {"kind": "app", "group_id": group, "payload": payload}


def _apply(  # noqa: PLR0912, PLR0915 - one branch per step
    e: Any, stale: set[str], last: list[int], op: str, args: dict[str, Any]
) -> dict[str, Any]:
    """Run one step of the outbox's scheduling through the engine's methods,
    and what came of it."""
    from agentconnect.runtime.engine import Engine, RateLimitedError, TransientError  # noqa: PLC0415

    store, clock = e.store, e.clock
    result: Any = None
    if op == "enqueue":
        payload = args["payload"]
        result = store.enqueue(args["kind"], args["group_id"], payload, clock.millis // 1000)
        args = {**args, "payload": json.dumps(payload)}
    elif op == "next":
        row = Engine._next_row(e)
        result = None if row is None else row.seq
        if row is not None:
            last.append(row.seq)
    elif op == "tick":
        clock.millis += args["millis"]
    elif op == "postpone":
        Engine._postpone(e, args["seq"])
    elif op == "requeue":
        Engine._requeue(e, args["seq"])
    elif op == "refused":
        try:
            Engine._refused_for_now(e, args["seq"], "g", args["code"])
            result = "fail"
        except RateLimitedError:
            result = "pause"
        except TransientError:
            result = "postpone"
    elif op == "finish":
        seq, done = args["seq"], args["done"]
        # The end of a run of row ``seq`` in ``Engine._outbox``.
        e._postponed.pop(seq, None)
        e._refusals.pop(seq, None)
        if done:
            e._throttle.reset()
        store.update_outbox(seq, state="done" if done else "failed")
    elif op == "connect":
        e.link.connections += 1
    elif op == "caught_up":
        e._caught_up = e.link.connections
    elif op == "stale":
        stale.clear()
        stale.update(args["groups"])
    elif op == "leaves":
        e.leaves.clear()
        e.leaves.update(args["groups"])
    elif op == "await":
        Engine._await_commit(e, args["group_id"])
    elif op == "pause":
        Engine._pause_outbox(e)
    elif op == "force":
        # The next draws, chosen so a time lands on a whole millisecond.
        e.options.backoff_rng.forced.extend(args["units"])
    else:
        clock.slept.clear()
        asyncio.run(Engine._outbox_idle(e))
        result = clock.slept[0] if clock.slept else None
    known = {g.group_id for g in store.groups()}
    return {
        "op": op,
        "args": args,
        "result": result,
        "now_millis": clock.millis,
        "connections": e.link.connections,
        "caught_up": e._caught_up,
        "stale": sorted(stale & known),
        **({"leaves": sorted(e.leaves)} if e.leaves else {}),
        "state": _state(e),
    }


def _app(group: str, n: int) -> tuple[str, dict[str, Any]]:
    return "enqueue", {"kind": "app", "group_id": group, "payload": {"msg_id": f"s{n}"}}


def _commit(group: str, n: int) -> tuple[str, dict[str, Any]]:
    payload = {"msg_id": f"s{n}", "intent": {"type": "update"}}
    return "enqueue", {"kind": "commit", "group_id": group, "payload": payload}


def _scripted_schedule() -> list[tuple[str, dict[str, Any]]]:
    """The cases where rows could go out of order, each ending with its rows
    finished: interleaved lanes with a postponed head; a stale group whose
    content waits while its commit goes past it; the wait after a reconnect,
    where an application message holds its own lane only and the wait ends
    with the drain or after APP_HOLD_SECS; a row whose last try is used up;
    and the idle wait with nothing to wait for; a row that waits on a
    locked keystore, moved to the end of the queue with its backoff, so the
    row of its lane behind it goes first."""
    g1, g2 = GROUP, OTHER_GROUP
    nxt: tuple[str, dict[str, Any]] = ("next", {})
    done: tuple[str, dict[str, Any]] = ("finish", {"seq": -1, "done": True})
    frame = ("enqueue", {"kind": "frame", "group_id": None, "payload": {"frame": {"t": "join"}}})
    return [
        ("due", {}),
        # Interleaved lanes: g1's head waits out its backoff, g2 and a
        # frame go on, g1's second row waits behind its head.
        _app(g1, 1),
        _commit(g2, 2),
        _app(g1, 3),
        _commit(g2, 4),
        frame,
        nxt,
        ("postpone", {"seq": -1}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        done,
        nxt,
        ("due", {}),
        ("tick", {"millis": 499}),
        nxt,
        ("tick", {"millis": 501}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        # A stale group: its content waits in order, its commit goes past.
        ("stale", {"groups": [g1]}),
        _app(g1, 5),
        _app(g1, 6),
        _commit(g1, 7),
        _app(g2, 8),
        nxt,
        done,
        nxt,
        done,
        nxt,
        ("stale", {"groups": []}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        # After a reconnect: g1's application message waits and holds its
        # lane, g2's commit goes; the drain ends the wait.
        ("connect", {}),
        _app(g1, 9),
        _commit(g1, 10),
        _commit(g2, 11),
        nxt,
        ("due", {}),
        done,
        nxt,
        ("caught_up", {}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        # A drain that never completes holds them APP_HOLD_SECS at most.
        ("connect", {}),
        _app(g2, 12),
        nxt,
        ("due", {}),
        ("tick", {"millis": 59_999}),
        nxt,
        ("tick", {"millis": 1}),
        nxt,
        done,
        ("caught_up", {}),
        # A row whose "not now" answers use up its tries; a pause first.
        _commit(g1, 13),
        nxt,
        ("refused", {"seq": -1, "code": "rate_limited"}),
        ("pause", {}),
        nxt,
        ("due", {}),
        ("tick", {"millis": 2000}),
        *[("refused", {"seq": -1, "code": "internal"}) for _ in range(8)],
        ("finish", {"seq": -1, "done": False}),
        ("due", {}),
        # A postponed row runs at its time, not only after it.
        _app(g2, 14),
        nxt,
        ("force", {"units": [0.0]}),
        ("postpone", {"seq": -1}),
        ("tick", {"millis": 499}),
        nxt,
        ("tick", {"millis": 1}),
        nxt,
        done,
        # A row that waits on a locked keystore after one wait in place:
        # moved to the end of the queue with its backoff (`_requeue`), and
        # its run's own postponement of the old seq dropped as finished;
        # the commit behind it goes first.
        _commit(g1, 15),
        _commit(g1, 16),
        nxt,
        ("postpone", {"seq": -1}),
        ("tick", {"millis": 61_000}),
        nxt,
        ("requeue", {"seq": -1}),
        ("postpone", {"seq": -1}),
        nxt,
        done,
        nxt,
        ("due", {}),
        ("tick", {"millis": 61_000}),
        nxt,
        done,
    ]


def _scripted_leaves(queued: list[int]) -> list[tuple[str, dict[str, Any]]]:
    """A leave that waits for its commit, once the rows ``queued`` are
    finished: g1's messages not sealed yet wait in order, its commit, a
    sealed message and a ceremony's go past them, g2 goes on; the outbox
    looks again after COMMIT_RECHECK_SECS; and the messages go, in order,
    once the leave is taken in. The same in a group that is stale besides,
    and with a row that waits out its backoff."""
    g1, g2 = GROUP, OTHER_GROUP
    nxt: tuple[str, dict[str, Any]] = ("next", {})
    done: tuple[str, dict[str, Any]] = ("finish", {"seq": -1, "done": True})
    sealed = {"msg_id": "s4", "env": {"v": 0}}
    ceremony = {"msg_id": "s5", "sas": {"run": "r"}}
    return [
        *[("finish", {"seq": seq, "done": True}) for seq in queued],
        ("stale", {"groups": []}),
        ("caught_up", {}),
        ("tick", {"millis": 61_000}),
        ("due", {}),
        ("leaves", {"groups": [g1]}),
        _app(g1, 1),
        _app(g1, 2),
        nxt,
        ("await", {"group_id": g1}),
        nxt,
        ("due", {}),
        _commit(g1, 3),
        ("enqueue", {"kind": "app", "group_id": g1, "payload": sealed}),
        ("enqueue", {"kind": "app", "group_id": g1, "payload": ceremony}),
        _app(g2, 6),
        nxt,
        # The commit waits out a backoff: g2 goes on, g1 waits behind it.
        ("postpone", {"seq": -1}),
        nxt,
        done,
        nxt,
        ("tick", {"millis": 2000}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        done,
        nxt,
        ("tick", {"millis": 57_999}),
        nxt,
        ("due", {}),
        ("tick", {"millis": 1}),
        nxt,
        ("due", {}),
        # Stale besides: still held, and held on by either alone.
        ("stale", {"groups": [g1]}),
        nxt,
        ("leaves", {"groups": []}),
        nxt,
        ("due", {}),
        ("stale", {"groups": []}),
        nxt,
        done,
        nxt,
        done,
        nxt,
        ("due", {}),
    ]


def _resolve(args: dict[str, Any], last: list[int]) -> dict[str, Any]:
    """A scripted step's ``seq``: ``-1`` is the row the last ``next`` gave."""
    return {**args, "seq": last[-1]} if args.get("seq") == -1 else args


def schedule_vectors() -> dict[str, Any]:
    """The engine's scheduling methods over a real store on a copy of the
    data-directory fixture, for ``testdata/runtime-outbox-schedule.json``."""
    from agentconnect.store import GroupRow, Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    units = _Units(SEED + 2)
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        try:
            for group in SCHEDULE_GROUPS[1:]:
                store.add_group(GroupRow(group, "n", "", {}, "", "active", False, None, 0, 0, 0, 0))
            for row in store.outbox():
                store.update_outbox(row.seq, state="done")  # the fixture's own rows
            clock = _Clock(START * 1000)
            stale: set[str] = set()
            leaves: set[str] = set()
            e = _engine(store, clock, units, stale, leaves)
            last: list[int] = []
            steps = []

            def run(op: str, args: dict[str, Any]) -> None:
                units.drawn.clear()
                step = _apply(e, stale, last, op, _resolve(args, last))
                step["units"] = list(units.drawn)
                steps.append(step)

            for op, args in _scripted_schedule():
                run(op, args)
            for _ in range(700):
                run(*_pick(rng, e, last))
            for op, args in _scripted_leaves([row.seq for row in store.outbox()]):
                run(op, args)
            for _ in range(400):
                run(*_pick_leaves(rng, e, last))
        finally:
            store.close()
    return {"constants": _schedule_constants(), "steps": steps}


def _schedule_constants() -> dict[str, Any]:
    """The engine's outbox constants, and which relay error codes say "not
    now": every code SPEC 8.4 names, with ``RETRYABLE_RELAY_ERRORS``'s
    answer for each."""
    from agentconnect.runtime import engine  # noqa: PLC0415

    codes = sorted({*engine.RETRYABLE_RELAY_ERRORS, *_RELAY_CODES})
    return {
        "app_hold_secs": engine.APP_HOLD_SECS,
        "commit_recheck_secs": engine.COMMIT_RECHECK_SECS,
        "rate_window_secs": engine.RATE_WINDOW_SECS,
        "max_commit_attempts": engine.MAX_COMMIT_ATTEMPTS,
        "pause": sorted(engine.PAUSE_RELAY_ERRORS),
        "wait": sorted(engine.WAIT_RELAY_ERRORS),
        "retryable": {code: code in engine.RETRYABLE_RELAY_ERRORS for code in codes},
    }


#: Relay error codes (SPEC 8.4) besides the retryable ones, for the
#: constants' table: each must answer "no".
_RELAY_CODES = (
    "auth_failed",
    "bad_request",
    "door_not_open",
    "epoch_conflict",
    "forbidden",
    "invite_not_open",
    "not_member",
    "quota_exceeded",
    "too_large",
    "unauthorized",
    "unauthorized_commit",
    "unknown_group",
    "",
)


# -- sealing and sending an application message -----------------------------------

APP_GROUP = GROUP
MAILBOX = "mbox-self"
SEND_CODES = (
    "epoch_conflict",
    "epoch_conflict",
    "internal",
    "rate_limited",
    "storage_full",
    "over_budget",
    "unknown_group",
    "not_member",
    "bad_request",
)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class _Script:
    """A case's answers, taken in order, and the calls made, as text both
    runtimes write the same way."""

    def __init__(self, case: dict[str, Any]) -> None:
        self.case = case
        self.calls: list[str] = []
        self.taken: dict[str, int] = {}

    def next(self, key: str) -> Any:
        i = self.taken.get(key, 0)
        self.taken[key] = i + 1
        answers = self.case[key]
        return answers[min(i, len(answers) - 1)]

    def call(self, text: str) -> None:
        self.calls.append(text)


def _app_engine(script: _Script) -> Any:  # noqa: PLR0915 - one stand-in per piece
    """A stand-in engine whose pieces answer from ``script`` and record
    each call, with the real methods of the send path bound to it."""
    from agentconnect.relay import NotConnectedError, RelayError  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine, TransientError  # noqa: PLC0415

    case = script.case
    rows: dict[int, Any] = {}

    class Tx:
        def __enter__(self) -> None:
            script.call("tx")

        def __exit__(self, kind: Any, *_: Any) -> None:
            script.call("tx_end" if kind is None else "tx_rollback")

    def update_outbox(seq: int, payload: Any = None, state: Any = None) -> None:
        text = None if payload is None else json.dumps(payload)
        script.call(f"update_outbox:{seq}:{text}:{state}")

    def enqueue(kind: str, group_id: str, payload: Any, now: int) -> int:
        seq = case["update_seq"]
        script.call(f"enqueue:{kind}:{group_id}:{json.dumps(payload)}:{now}")
        return int(seq)

    def outbox_row(seq: int) -> Any:
        from agentconnect.store import OutboxRow  # noqa: PLC0415

        state = case["update_state"]
        script.call(f"outbox_row:{seq}")
        if state is None:
            return None
        return OutboxRow(seq, "commit", APP_GROUP, {"intent": {"type": "update"}}, state)

    def group(group_id: str) -> Any:
        script.call(f"group:{group_id}")
        return None if case["group_after"] is None else _app_group(case["group_after"])

    def bump(group_id: str) -> None:
        script.call(f"bump_messages:{group_id}")

    store = types.SimpleNamespace(
        tx=Tx,
        update_outbox=update_outbox,
        enqueue=enqueue,
        outbox_row=outbox_row,
        group=group,
        bump_messages=bump,
    )

    def epoch(gid: bytes) -> int:
        e = script.next("epochs")
        script.call(f"epoch:{_b64(gid)}:{e}")
        return int(e)

    def pending(gid: bytes) -> bool:
        p = case["pending"]
        script.call(f"has_pending_proposals:{_b64(gid)}:{p}")
        return bool(p)

    def seal(gid: bytes, inner: bytes) -> bytes:
        script.call(f"seal:{_b64(gid)}:{inner.decode()}")
        if case["seal_fails"]:
            raise TransientError(None, "seal")
        return hashlib.sha256(inner).digest()[:8]

    def members(gid: bytes) -> list[str]:
        alone = case["alone"]
        script.call(f"alone:{_b64(gid)}:{alone}")
        return ["me"] if alone else ["me", "other"]

    client = types.SimpleNamespace(
        epoch=epoch, has_pending_proposals=pending, seal=seal, members=members
    )

    def update_due(g: Any) -> bool:
        due = script.next("update_due")
        script.call(f"update_due:{g.group_id}:{g.epoch}:{due}")
        return bool(due)

    def defer(group_id: str) -> bool:
        d = case["defer"]
        script.call(f"sas_defer:{group_id}:{d}")
        return bool(d)

    def stale(meta: Any, e: int) -> bool:
        st = case["stale"]
        script.call(f"sas_stale:{json.dumps(meta)}:{e}:{st}")
        return bool(st)

    def on_sealed(meta: Any) -> None:
        script.call(f"sas_on_sealed:{json.dumps(meta)}")

    def on_sent(meta: Any) -> None:
        script.call(f"sas_on_sent:{json.dumps(meta)}")

    sas = types.SimpleNamespace(defer=defer, stale=stale, on_sealed=on_sealed, on_sent=on_sent)

    def floor_seal(group_id: str, payload: Any, e: int) -> Any:
        script.call(f"floor_seal:{group_id}:{json.dumps(payload)}:{e}")
        payload["inner"]["body"]["counter"] = e + 1
        return case["floor_event"]

    def confirmed(group_id: str, msg_id: str) -> None:
        script.call(f"floor_confirmed:{group_id}:{msg_id}")

    floor = types.SimpleNamespace(seal=floor_seal, confirmed=confirmed)

    def fresh_seal(inner: Any, e: int) -> None:
        script.call(f"freshness_seal:{json.dumps(inner)}:{e}")
        if inner.get("kind") == "beacon":
            inner["body"] = {"epoch": e, "at": START}

    groups = types.SimpleNamespace(update_due=update_due)

    async def notify(event: Any) -> None:
        script.call(f"notify:{json.dumps(event)}")

    async def request(frame: Any, msg_id: Any) -> Any:
        answer = script.next("answers")
        script.call(f"request:{json.dumps(frame)}:{msg_id}:{answer}")
        if answer == "not_connected":
            raise NotConnectedError
        if answer != "ok":
            raise RelayError(answer)
        return {}

    async def run_commit(row: Any, g: Any) -> str:
        outcome = case["commit"]
        script.call(f"run_commit:{row.seq}:{g.group_id}:{outcome}")
        if outcome == "transient":
            raise TransientError(g.group_id, "commit")
        return str(outcome)

    async def on_group_refused(group_id: str, code: str) -> None:
        script.call(f"on_group_refused:{group_id}:{code}")
        if case["refused_raises"]:
            raise TransientError(group_id, "refused")

    e = types.SimpleNamespace(
        store=store,
        client=client,
        groups=groups,
        sas=sas,
        floor=floor,
        freshness=types.SimpleNamespace(seal=fresh_seal),
        mailbox=MAILBOX,
        now=lambda: START,
        _notify=notify,
        _request=request,
        _run_commit=run_commit,
        on_group_refused=on_group_refused,
        _fail_codes={},
        _refusals=dict(case["refusals"]),
    )
    e._cadence_update = types.MethodType(Engine._cadence_update, e)
    e._sas_unsealable = types.MethodType(Engine._sas_unsealable, e)
    e._check_sealable = types.MethodType(Engine._check_sealable, e)
    e._refused_for_now = types.MethodType(Engine._refused_for_now, e)
    del rows
    return e


def _app_group(g: dict[str, Any]) -> Any:
    from agentconnect.store import GroupRow  # noqa: PLC0415

    return GroupRow(
        APP_GROUP, "n", "", {}, "", "active", g["out_of_sync"], None, g["epoch"], 0, 0, 0
    )


def _app_case(rng: random.Random) -> dict[str, Any]:
    """A row, a group and every answer the run may need."""
    payload: dict[str, Any] = {"msg_id": rng.choice(["m1", "m2"])}
    kind = rng.choice(["a2a.message", "a2a.message", "beacon", "control.floor"])
    inner: dict[str, Any] = {
        "kind": kind,
        "seq": rng.randint(1, 9),
        "body": {"text": rng.choice(["hi", 'ü\\n"x"' + chr(0x2028), "\U0001f600", "\x01\x1f\x7f"])},
        "a": rng.choice([1, 1.5, True, None, [1, {"z": 0, "b": 1}]]),
    }
    if rng.random() < 0.5:
        inner = dict(reversed(inner.items()))
    payload["inner"] = inner
    if kind == "control.floor" or rng.random() < 0.1:
        payload["floor"] = rng.choice([True, 1, 0, False])
    if rng.random() < 0.25:
        payload["sas"] = rng.choice([{"run": "r", "kind": "commit", "epoch": 3}, None])
    if rng.random() < 0.2:
        payload["update_row"] = rng.choice([7, None])
    if rng.random() < 0.15:
        payload["env"] = {"v": 0, "kind": "application", "msg_id": payload["msg_id"], "ct": "AA"}
    answers = [rng.choice(["ok", "ok", *SEND_CODES]) for _ in range(rng.randint(1, 9))]
    if rng.random() < 0.1:
        answers = ["epoch_conflict"] * 9
    if rng.random() < 0.05:
        answers.insert(rng.randrange(len(answers)), "not_connected")
    return {
        "payload": payload,
        "group": {"out_of_sync": rng.random() < 0.08, "epoch": rng.randint(1, 5)},
        "update_due": [rng.random() < 0.3 for _ in range(rng.randint(1, 3))],
        "defer": rng.random() < 0.2,
        "epochs": [rng.randint(1, 6) for _ in range(rng.randint(1, 3))],
        "stale": rng.random() < 0.2,
        "pending": rng.random() < 0.2,
        "seal_fails": rng.random() < 0.08,
        "floor_event": rng.choice([None, None, {"type": "floor_changed", "n": 1}]),
        "answers": answers,
        # The message's own row's "not now" count, and the cadence Update's.
        "refusals": [[seq, n] for seq in (1, 7) for n in [rng.choice([0, 0, 3, 6, 7])] if n],
        "update_seq": 7,
        "update_state": rng.choice(["queued", "queued", "done", None]),
        "commit": rng.choice(["done", "done", "failed", "transient"]),
        "group_after": rng.choice([None, {"out_of_sync": False, "epoch": rng.randint(1, 6)}]),
    }


def _app_run(case: dict[str, Any]) -> dict[str, Any]:
    """Run ``Engine._run_app`` on ``case``: its calls and how it ended."""
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415
    from agentconnect.store import OutboxRow  # noqa: PLC0415

    script = _Script(case)
    e = _app_engine(script)
    row = OutboxRow(1, "app", APP_GROUP, case["payload"], "queued")
    try:
        state = asyncio.run(Engine._run_app(e, row, _app_group(case["group"])))
        ended = {"state": state, "code": e._fail_codes.get(1)}
    except Exception as exc:
        ended = {"raised": type(exc).__name__}
    return {"calls": script.calls, "ended": ended, "refusals": sorted(e._refusals.items())}


def send_app_vectors() -> dict[str, Any]:
    """``Engine._run_app`` over seeded cases, for ``testdata/runtime-send-app.json``."""
    rng = random.Random(SEED + 3)  # noqa: S311 - test vectors, not secrets
    # Drawn apart, so the cases the other draws make stay as they were.
    refusals = random.Random(SEED + 7)  # noqa: S311 - test vectors, not secrets
    alone = random.Random(SEED + 8)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(170):
        case = _app_case(rng)
        # Telling the group of a refusal fails for now: the row stays queued.
        case["refused_raises"] = refusals.random() < 0.2
        # Nobody else is in the group to receive it.
        case["alone"] = alone.random() < 0.15
        # Key order matters to what is sealed and stored: the payload and
        # the floor's event are kept as their JSON text too.
        texts = {
            "payload_text": json.dumps(case["payload"]),
            "floor_event_text": json.dumps(case["floor_event"]),
        }
        cases.append({"case": {**case, **texts}, **_app_run(json.loads(json.dumps(case)))})
    return {"cases": cases}


# -- building, sending and confirming a commit ---------------------------------------

WELCOME_NOT_SENT_CODE = "welcome_not_sent"
COMMIT_CODES = (
    "epoch_conflict",
    "epoch_conflict",
    "internal",
    "rate_limited",
    "over_budget",
    "unknown_group",
    "not_member",
    "bad_request",
)


def _core_exc(kind: str) -> Exception:
    """A core failure of ``kind``: a panic for ``panic``, else an
    ``AgentConnectError`` of that kind."""
    import agentconnect_core as ac  # noqa: PLC0415

    if kind == "panic":
        return ac.CoreError("panic")
    e = ac.AgentConnectError(kind)
    e.kind = kind  # type: ignore[attr-defined]
    return e


def _commit_engine(script: _Script) -> Any:  # noqa: PLR0915 - one stand-in per piece
    """A stand-in engine whose pieces answer from ``script`` and record each
    call, with the real methods of the commit path bound to it."""
    from agentconnect.relay import RelayError  # noqa: PLC0415
    from agentconnect.runtime.engine import DaemonError, Engine, TransientError  # noqa: PLC0415
    from agentconnect.store import OutboxRow  # noqa: PLC0415

    case = script.case
    kv: dict[str, str] = dict(case["kv"])
    ids = iter(range(1, 100))

    class Tx:
        def __enter__(self) -> None:
            script.call("tx")

        def __exit__(self, kind: Any, *_: Any) -> None:
            script.call("tx_end" if kind is None else "tx_rollback")

    def group(group_id: str) -> Any:
        g = script.next("groups")
        script.call(f"group:{group_id}")
        if g is None:
            return None
        from agentconnect.store import GroupRow  # noqa: PLC0415

        return GroupRow(
            APP_GROUP,
            "n",
            "",
            {},
            "",
            g["status"],
            g["out_of_sync"],
            g["reason"],
            g["epoch"],
            0,
            0,
            0,
        )

    def outbox_row(seq: int) -> Any:
        state = case["row_state"]
        script.call(f"outbox_row:{seq}")
        return None if state is None else OutboxRow(seq, "commit", APP_GROUP, {}, state)

    def update_outbox(seq: int, payload: Any = None, state: Any = None) -> None:
        text = None if payload is None else json.dumps(payload)
        script.call(f"update_outbox:{seq}:{text}:{state}")

    def kv_get(key: str) -> Any:
        script.call(f"kv_get:{key}")
        return kv.get(key)

    def kv_set(key: str, value: str) -> None:
        script.call(f"kv_set:{key}:{value}")
        kv[key] = value

    def inbox_state(sender: str, msg_id: str) -> Any:
        state = script.next("inbox")
        script.call(f"inbox_state:{sender}:{msg_id}")
        return state

    def approval(request_id: str) -> Any:
        a = case["approval"]
        script.call(f"approval:{request_id}")
        return None if a is None else dict(a)

    def invite(invite_id: str) -> Any:
        expires = case["invite_expires"]
        script.call(f"invite:{invite_id}")
        return None if expires is None else {"expires_at": expires}

    def set_approval_status(request_id: str, status: str) -> None:
        script.call(f"set_approval_status:{request_id}:{status}")

    def set_display_name(group_id: str, identity: str, name: str) -> None:
        script.call(f"set_display_name:{group_id}:{identity}:{name}")

    def enqueue(kind: str, group_id: Any, payload: Any, now: int) -> int:
        script.call(f"enqueue:{kind}:{group_id}:{json.dumps(payload)}:{now}")
        return 99

    store = types.SimpleNamespace(
        tx=Tx,
        group=group,
        outbox_row=outbox_row,
        update_outbox=update_outbox,
        kv_get=kv_get,
        kv_set=kv_set,
        inbox_state=inbox_state,
        approval=approval,
        invite=invite,
        set_approval_status=set_approval_status,
        set_display_name=set_display_name,
        enqueue=enqueue,
    )

    def core(key: str, text: str) -> Any:
        answer = script.next(key)
        script.call(f"{text}:{answer}")
        if isinstance(answer, str):
            raise _core_exc(answer)
        return answer

    def discard(gid: bytes) -> None:
        script.call(f"discard_pending_commit:{_b64(gid)}")
        if case["discard_raises"]:
            raise _core_exc("other")

    def merged(gid: bytes, ct: bytes) -> bool:
        return bool(core("merged", f"own_commit_merged:{_b64(gid)}:{_b64(ct)}"))

    def pending(gid: bytes) -> bool:
        return bool(core("pending_commit", f"has_pending_commit:{_b64(gid)}"))

    def journal() -> Any:
        answer = core("journal", "journal_pending")
        key = f"{MAILBOX}/{case['msg_id']}"
        other = {"key": f"{MAILBOX}/other", "event": {"type": "own_commit_confirmed"}}
        mine = {"key": key, "event": {"type": "own_commit_confirmed"}}
        return [other, {"key": key, "event": None}] + ([mine] if answer else [])

    def confirm(gid: bytes, msg_id: str, *, key: str, context: Any) -> Any:
        del context
        answer = script.next("confirm")
        script.call(f"confirm_pending_commit:{_b64(gid)}:{msg_id}:{key}:{answer}")
        if isinstance(answer, str):
            raise _core_exc(answer)
        return dict(answer)

    client = types.SimpleNamespace(
        discard_pending_commit=discard,
        own_commit_merged=merged,
        has_pending_commit=pending,
        journal_pending=journal,
        confirm_pending_commit=confirm,
    )

    def build(gid: bytes, intent: Any) -> Any:
        answer = case["build"]
        script.call(f"build:{_b64(gid)}:{json.dumps(intent)}:{answer}")
        if answer == "benign":
            raise _core_exc("nothing_to_commit")
        if answer == "unchanged":
            raise DaemonError("unchanged", "x")
        if answer == "refused":
            raise _core_exc("unauthorized")
        if answer == "not_permitted":
            raise DaemonError("not_permitted", "x")
        if answer == "other":
            raise DaemonError("gone", "x")
        if answer in ("transient", "panic"):
            raise _core_exc(answer)
        out = {
            "epoch": case["built_epoch"],
            "msg_id": case["msg_id"],
            "routing": {"to": ["mb2", "mb1"], "all": True},
            "commit": b"commit-" + case["msg_id"].encode(),
        }
        if case["built_welcome"]:
            out["welcome"] = b"welcome"
        return out

    async def request(frame: Any, msg_id: Any) -> Any:
        answer = script.next("answers")
        script.call(f"request:{json.dumps(frame)}:{msg_id}:{answer}")
        if answer != "ok":
            code, _, current = answer.partition(":")
            raise RelayError(code, current_epoch=int(current) if current else None)
        return {}

    def recorder(name: str) -> Any:
        async def call(*args: Any, **kwargs: Any) -> None:
            parts = [str(a) if not isinstance(a, dict) else json.dumps(a) for a in args]
            parts += [f"{k}={v}" for k, v in sorted(kwargs.items())]
            script.call(":".join([name, *parts]))

        return call

    async def await_earlier_frames(group_id: str) -> None:
        answer = script.next("frames")
        script.call(f"await_earlier_frames:{group_id}:{answer}")
        if answer != "ok":
            raise TransientError(group_id, "frames_pending")

    async def settle_recorded(env: Any) -> None:
        script.call(f"settle_recorded:{json.dumps(env)}")

    async def finish(env: Any, event: Any, *, from_relay: bool, path: str) -> None:
        script.call(f"finish:{json.dumps(env)}:{json.dumps(event)}:{from_relay}:{path}")

    async def emit(group_id: str, etype: str, **data: Any) -> None:
        script.call(f"emit:{group_id}:{etype}:{json.dumps(data)}")

    async def mark_out_of_sync(group_id: str, reason: str, *, cause: str) -> None:
        script.call(f"mark_out_of_sync:{group_id}:{reason}:{cause}")

    def drained() -> bool:
        d = case["drained"]
        script.call(f"drained:{d}")
        return bool(d)

    def add_failed(request_id: str, code: str) -> None:
        script.call(f"knock_add_failed:{request_id}:{code}")

    async def after_add(seq: int, g: Any, intent: Any, payload: Any) -> None:
        script.call(
            f"knock_after_add:{seq}:{g.group_id}:{json.dumps(intent)}:{json.dumps(payload)}"
        )

    def join_withdrawn(group_id: str, a: Any) -> bool:
        w = case["withdrawn"]
        script.call(f"join_withdrawn:{group_id}:{a['request_id']}:{w}")
        return bool(w)

    # The real _undo_join and _welcome_failed set these codes.
    def undo_join(row: Any, g: Any, intent: Any, a: Any) -> None:
        script.call(f"undo_join:{row.seq}:{g.group_id}:{json.dumps(intent)}:{a['request_id']}")
        e._fail_codes[row.seq] = "not_built"

    def welcome_failed(row: Any, g: Any, intent: Any, a: Any) -> None:
        script.call(f"welcome_failed:{row.seq}:{g.group_id}:{json.dumps(intent)}:{a['request_id']}")
        e._fail_codes[row.seq] = WELCOME_NOT_SENT_CODE

    e = types.SimpleNamespace(
        store=store,
        client=client,
        mailbox=MAILBOX,
        now=lambda: case["now"],
        _build=build,
        _request=request,
        on_group_refused=recorder("on_group_refused"),
        emit=emit,
        mark_out_of_sync=mark_out_of_sync,
        _await_epoch=recorder("await_epoch"),
        drained=drained,
        _await_earlier_frames=await_earlier_frames,
        _settle_recorded=settle_recorded,
        _finish=finish,
        knocks=types.SimpleNamespace(add_failed=add_failed, after_add=after_add),
        _join_withdrawn=join_withdrawn,
        _undo_join=undo_join,
        _welcome_failed=welcome_failed,
        groups=types.SimpleNamespace(
            mismatch_leaves=types.SimpleNamespace(keeps=lambda _g: bool(case.get("reported")))
        ),
        failpoints=types.SimpleNamespace(hit=lambda _: None),
        _outbox_wake=types.SimpleNamespace(set=lambda: script.call("wake_outbox")),
        _fail_codes={},
        _refusals=dict(case["refusals"]),
    )
    import itertools  # noqa: PLC0415

    counter = itertools.count(1)
    e.__dict__["_new_msg_id"] = lambda: f"new{next(counter)}"
    for name in (
        "_discard_refused",
        "_count_missing_winner",
        "_own_commit_landed",
        "_report_refused_delivery",
        "_recorded_own",
        "_own_commit_never_merged",
        "_confirm_own",
        "_send_commit",
        "_build_commit",
        "_fail_intent",
        "_commit_followups",
        "_welcome_deadline",
        "_refused_for_now",
    ):
        setattr(e, name, types.MethodType(getattr(Engine, name), e))
    del ids
    return e


def _commit_case(rng: random.Random) -> dict[str, Any]:
    """A commit row, the group's states and every answer the run may need."""
    msg_id = rng.choice(["c1", "c2"])
    kind = rng.choice(["add", "add", "knock_add", "update", "remove"])
    intent: dict[str, Any] = {"type": kind}
    if kind in ("add", "knock_add"):
        intent["request_id"] = "r1"
    payload: dict[str, Any] = {"intent": intent}
    built_epoch = rng.randint(2, 5)
    if rng.random() < 0.3:
        payload["env"] = {
            "v": 0,
            "kind": "commit",
            "group_id": APP_GROUP,
            "epoch": built_epoch,
            "msg_id": msg_id,
            "sender": MAILBOX,
            "routing": {},
            "ct": _b64(b"commit-" + msg_id.encode()),
        }
        if rng.random() < 0.5:
            payload["welcome"] = _b64(b"welcome")
    if rng.random() < 0.15:
        payload["confirmed"] = rng.choice([True, 1])
    for flag in ("welcome_sent", "consume_queued"):
        if rng.random() < 0.1:
            payload[flag] = True
    if rng.random() < 0.1:
        payload["welcome_msg_id"] = "w0"
    group = lambda: rng.choice(  # noqa: E731
        [{"status": "active", "out_of_sync": False, "reason": None, "epoch": built_epoch}] * 14
        + [
            {"status": "active", "out_of_sync": False, "reason": None, "epoch": built_epoch + 1},
            {
                "status": "active",
                "out_of_sync": True,
                "reason": rng.choice([None, "", "fork"]),
                "epoch": 1,
            },
            {"status": "left", "out_of_sync": False, "reason": None, "epoch": 1},
            None,
        ]
    )
    answers = [
        rng.choice(
            ["ok", "ok", *COMMIT_CODES, f"epoch_conflict:{built_epoch + rng.choice([0, 1])}"]
        )
        for _ in range(rng.randint(1, 9))
    ]
    if rng.random() < 0.1:
        answers = [f"epoch_conflict:{built_epoch + 1}"] * 9
    core_answers = lambda p_true: [  # noqa: E731
        rng.choice([True] * p_true + [False] * 12 + ["transient", "other", "other", "panic"])
        for _ in range(rng.randint(1, 4))
    ]
    kv: list[list[str]] = []
    if rng.random() < 0.2:
        kv.append([f"own-commit-confirmed/{APP_GROUP}", rng.choice([msg_id, "other"])])
    if rng.random() < 0.4:
        kv.append([f"no-winner/{APP_GROUP}", rng.choice(["", "1", "2", "5"])])
    approval = None
    if kind == "add" and rng.random() < 0.9:
        approval = {
            "request_id": "r1",
            "invite_id": "inv1",
            "group_id": APP_GROUP,
            "request": "{}",
            "identity": "ac:v0:bob",
            "display_name": "Bob",
            "mailbox_id": "mb2",
            "received_at": START,
            "status": rng.choice(["approving", "approving", "pending"]),
            "instance_id": rng.choice([None, "i1"]),
        }
    return {
        "msg_id": msg_id,
        "payload": payload,
        "groups": [group() for _ in range(rng.randint(1, 4))],
        "build": rng.choice(
            ["ok"] * 8
            + ["benign", "unchanged", "refused", "not_permitted", "other", "transient", "panic"]
        ),
        "built_epoch": built_epoch,
        "built_welcome": kind == "add" and rng.random() < 0.8,
        "answers": answers,
        "merged": core_answers(1),
        "pending_commit": core_answers(2),
        "journal": core_answers(1),
        "inbox": [rng.choice([None, None, "done"]) for _ in range(rng.randint(1, 3))],
        "frames": [rng.choice(["ok"] * 12 + ["transient"]) for _ in range(2)],
        "confirm": [
            rng.choice([{"epoch": built_epoch + 1}] * 10 + ["transient", "other", "other", "panic"])
        ],
        "discard_raises": rng.random() < 0.2,
        "drained": rng.random() < 0.7,
        "row_state": rng.choice(["queued"] * 4 + ["done", "failed", None]),
        "kv": kv,
        "refusals": [[1, n] for n in [rng.choice([0, 0, 6, 7])] if n],
        "approval": approval,
        "invite_expires": rng.choice([None, START, START + 10_000]),
        "now": START + rng.choice([0, 10_000]),
        "withdrawn": rng.random() < 0.15,
    }


def _commit_run(case: dict[str, Any]) -> dict[str, Any]:
    """Run ``Engine._run_commit`` on ``case``: its calls and how it ended."""
    import agentconnect.runtime.engine as engine_module  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415
    from agentconnect.store import GroupRow, OutboxRow  # noqa: PLC0415

    script = _Script(case)
    e = _commit_engine(script)
    row = OutboxRow(1, "commit", APP_GROUP, case["payload"], "queued")
    group = GroupRow(
        APP_GROUP, "n", "", {}, "", "active", False, None, case["built_epoch"], 0, 0, 0
    )
    saved = engine_module.new_msg_id
    engine_module.new_msg_id = e._new_msg_id
    try:
        state = asyncio.run(Engine._run_commit(e, row, group))
        ended = {"state": state, "code": e._fail_codes.get(1)}
    except Exception as exc:
        ended = {"raised": type(exc).__name__}
    finally:
        engine_module.new_msg_id = saved
    return {"calls": script.calls, "ended": ended, "refusals": sorted(e._refusals.items())}


def _scripted_commit(case: dict[str, Any], n: int) -> dict[str, Any]:
    """Paths the random cases may miss: an Add whose Welcome goes out and
    whose invite's use is queued; one whose Welcome is due just inside the
    margin before the joiner stops waiting, and one exactly at that
    deadline, so neither is sent; and an approved knock's Add in a group out
    of sync for a reason of its own."""
    epoch = case["built_epoch"]
    active = {"status": "active", "out_of_sync": False, "reason": None, "epoch": epoch}
    approval = {
        "request_id": "r1",
        "invite_id": "inv1",
        "group_id": APP_GROUP,
        "request": "{}",
        "identity": "ac:v0:bob",
        "display_name": "Bob",
        "mailbox_id": "mb2",
        "received_at": START,
        "status": "approving",
        "instance_id": "i1",
    }
    add = {
        **case,
        "payload": {"intent": {"type": "add", "request_id": "r1"}},
        "groups": [active],
        "build": "ok",
        "built_welcome": True,
        "answers": ["ok"],
        "merged": [False],
        "pending_commit": [True],
        "inbox": [None],
        "frames": ["ok"],
        "confirm": [{"epoch": epoch + 1}],
        "kv": [],
        "approval": approval,
        "withdrawn": False,
        "now": START,
        "invite_expires": START + 10_000,
    }
    if n == 0:
        return add
    if n == 1:
        # The deadline is the expiry plus the grace, less the margin: 30 s
        # after the expiry. A second before it, the Welcome still goes.
        return {**add, "invite_expires": START - 29}
    if n == 3:
        # Exactly at the deadline: too late, not sent.
        return {**add, "invite_expires": START - 30}
    if n in (4, 5):
        # The relay refuses the Welcome for now: the send rate pauses the
        # outbox, and the Welcome goes again until the deadline. A full quota
        # is retried too, after the row's own backoff.
        return {**add, "answers": ["ok", "rate_limited" if n == 4 else "quota_exceeded"]}
    if n in (6, 7):
        # A mismatch is reported while the answer is waited for: whatever it
        # is, the row ends here and the leave settles the commit (SPEC 11.5).
        return {**add, "answers": ["ok" if n == 6 else "epoch_conflict"], "reported": True}
    out_of_sync = {**active, "out_of_sync": True, "reason": "fork"}
    return {
        **case,
        "payload": {"intent": {"type": "knock_add", "request_id": "r1"}},
        "groups": [out_of_sync],
    }


def send_commit_vectors() -> dict[str, Any]:
    """``Engine._run_commit`` over seeded cases, for ``testdata/runtime-send-commit.json``."""
    rng = random.Random(SEED + 4)  # noqa: S311 - test vectors, not secrets
    cases = []
    for i in range(210 + 8):
        case = _commit_case(rng)
        if i >= 210:
            case = _scripted_commit(case, i - 210)
        text = {"payload_text": json.dumps(case["payload"])}
        cases.append({"case": {**case, **text}, **_commit_run(json.loads(json.dumps(case)))})
    from agentconnect.runtime import engine  # noqa: PLC0415 - only these vectors

    limits = {
        name: getattr(engine, name)
        for name in (
            "CONFIRM_WAIT_SECS",
            "MAX_COMMIT_ATTEMPTS",
            "NO_WINNER_LIMIT",
            "REBUILD_WAIT_SECS",
        )
    }
    return {"limits": limits, "cases": cases}


# -- sending a frame -------------------------------------------------------------------

FRAME_CODES = (
    "internal",
    "internal",
    "rate_limited",
    "storage_full",
    "over_budget",
    "unknown_group",
    "not_member",
    "bad_request",
    "quota_exceeded",
)


def _frame_engine(script: _Script) -> Any:
    """A stand-in engine for ``_run_frame``, recording each call."""
    from agentconnect.relay import RelayError  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415

    case = script.case

    async def request(frame: Any, msg_id: Any) -> Any:
        answer = script.next("answers")
        script.call(f"request:{json.dumps(frame)}:{msg_id}:{answer}")
        if answer != "ok":
            raise RelayError(answer)
        return {}

    async def send_frame(payload: Any) -> str:
        script.call(f"knock_send_frame:{json.dumps(payload)}")
        return str(case["knock"])

    def recorder(name: str) -> Any:
        async def call(*args: Any) -> None:
            script.call(":".join([name, *map(str, args)]))

        return call

    def update_outbox(seq: int, payload: Any) -> None:
        script.call(f"update_outbox:{seq}:{json.dumps(payload)}")

    def await_welcome(invite_id: str) -> None:
        script.call(f"await_welcome:{invite_id}")

    def finish_join(invite_id: str, status: str) -> None:
        script.call(f"finish_join:{invite_id}:{status}")

    def forget_secret(name: str) -> None:
        script.call(f"forget_secret:{name}")

    async def emit(group_id: Any, etype: str, **data: Any) -> None:
        script.call(f"emit:{group_id}:{etype}:{json.dumps(data)}")

    def invite(invite_id: str) -> Any:
        script.call(f"invite:{invite_id}")
        inv = case["invite"]
        return None if inv is None else {"invite_id": invite_id, "max_uses": inv}

    def approvals(status: str) -> Any:
        script.call(f"approvals:{status}")
        return [{"invite_id": i} for i in case["approved"]]

    def set_invite_status(invite_id: str, status: str) -> None:
        script.call(f"set_invite_status:{invite_id}:{status}")

    def forget_requests(*invite_ids: str) -> None:
        script.call(f"forget_invite_requests:{':'.join(invite_ids)}")

    e = types.SimpleNamespace(
        store=types.SimpleNamespace(
            update_outbox=update_outbox,
            finish_join=finish_join,
            invite=invite,
            approvals=approvals,
            set_invite_status=set_invite_status,
        ),
        knocks=types.SimpleNamespace(send_frame=send_frame),
        _request=request,
        on_group_create_refused=recorder("on_group_create_refused"),
        on_group_refused=recorder("on_group_refused"),
        _forget_secret=forget_secret,
        emit=emit,
        _forget_invite_requests=forget_requests,
        _await_welcome=await_welcome,
        _fail_codes={},
        _refusals=dict(case["refusals"]),
    )
    for name in ("_release_refused", "_refused_for_now", "_sent_before", "_join_refused"):
        setattr(e, name, types.MethodType(getattr(Engine, name), e))
    return e


def _frame_case(rng: random.Random) -> dict[str, Any]:
    """A frame row and every answer the run may need."""
    t = rng.choice(
        ["group.create", "group.delete", "join", "invite.consume", "knock", "send", None]
    )
    frame: dict[str, Any] = {} if t is None else {"t": t}
    if t in ("group.create", "group.delete"):
        frame["group_id"] = rng.choice([APP_GROUP, APP_GROUP, 5])
    if t in ("join", "invite.consume"):
        frame["invite_id"] = rng.choice(["inv1", "inv1", 7])
    if t in ("send", None) or rng.random() < 0.1:
        frame["env"] = rng.choice(
            [{"group_id": APP_GROUP, "kind": "proposal"}, {"group_id": 3}, "env", {"kind": "x"}]
        )
    return {
        "payload": {"frame": frame, "msg_id": rng.choice(["f1", "f2"])},
        "answers": [rng.choice(["ok", "ok", *FRAME_CODES])],
        "refusals": [[1, n] for n in [rng.choice([0, 0, 6, 7])] if n],
        "knock": rng.choice(["done", "failed"]),
        "invite": rng.choice([None, 1, 2, 3]),
        "approved": rng.sample(["inv1", "inv1", "inv2", "7", "inv1"], rng.randint(0, 5)),
    }


def _frame_run(case: dict[str, Any]) -> dict[str, Any]:
    """Run ``Engine._run_frame`` on ``case``: its calls and how it ended."""
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415
    from agentconnect.store import OutboxRow  # noqa: PLC0415

    script = _Script(case)
    e = _frame_engine(script)
    row = OutboxRow(1, "frame", None, case["payload"], "queued")
    try:
        state = asyncio.run(Engine._run_frame(e, row))
        ended = {"state": state, "code": e._fail_codes.get(1)}
    except Exception as exc:
        ended = {"raised": type(exc).__name__}
    return {"calls": script.calls, "ended": ended, "refusals": sorted(e._refusals.items())}


def send_frame_vectors() -> dict[str, Any]:
    """``Engine._run_frame`` over seeded cases, for ``testdata/runtime-send-frame.json``."""
    rng = random.Random(SEED + 5)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(300):
        case = _frame_case(rng)
        text = {"payload_text": json.dumps(case["payload"])}
        cases.append({"case": {**case, **text}, **_frame_run(json.loads(json.dumps(case)))})
    # A join, sent for the first time or again, for each answer.
    for answer in ["ok", "invite_not_open", *dict.fromkeys(FRAME_CODES)]:
        for mark in ({}, {"sent": True}):
            frame = {"t": "join", "invite_id": "inv1"}
            case = {
                **{"payload": {"frame": frame, "msg_id": "f1", **mark}, "answers": [answer]},
                **{"refusals": [], "knock": "done", "invite": None, "approved": []},
            }
            text = {"payload_text": json.dumps(case["payload"])}
            cases.append({"case": {**case, **text}, **_frame_run(json.loads(json.dumps(case)))})
    return {"cases": cases}


# -- the outbox worker ------------------------------------------------------------------


class _Halt(BaseException):
    """Ends the stand-in's worker loop after its scripted turns."""


class _Pops(dict[Any, Any]):
    """A dict whose ``pop`` is recorded, as the worker's end of a row pops
    the scheduler's state."""

    def __init__(self, name: str, script: _Script) -> None:
        super().__init__()
        self.name, self.script = name, script

    @override
    def pop(self, key: Any, *default: Any) -> Any:  # type: ignore[override]
        self.script.call(f"{self.name}.pop:{key}")
        return super().pop(key, *default)


def _worker_engine(script: _Script, turns: int) -> Any:  # noqa: PLR0915 - one stand-in per piece
    """A stand-in engine for ``_outbox``, recording each call."""
    from agentconnect.relay import NotConnectedError  # noqa: PLC0415
    from agentconnect.runtime.engine import (  # noqa: PLC0415
        Engine,
        ProposalPendingError,
        RateLimitedError,
        TransientError,
    )
    from agentconnect.store import GroupRow, OutboxRow  # noqa: PLC0415

    case = script.case
    waited = [0]
    rows = iter(case["rows"])

    async def wait_connected() -> None:
        script.call("wait_connected")
        waited[0] += 1
        if waited[0] > turns:
            raise _Halt

    def next_row() -> Any:
        r = next(rows)
        script.call(f"next_row:{None if r is None else r['seq']}")
        if r is None:
            return None
        return OutboxRow(r["seq"], r["kind"], r["group_id"], r["payload"], "queued")

    async def idle() -> None:
        script.call("idle")

    outcomes = iter(case["outcomes"])

    def runner(name: str) -> Any:
        async def run(row: Any, *_: Any) -> str:
            outcome = next(outcomes)
            script.call(f"{name}:{row.seq}:{outcome}")
            kind, _, code = outcome.partition(":")
            if kind == "NotConnectedError":
                raise NotConnectedError
            if kind == "RateLimitedError":
                raise RateLimitedError(None, "rate_limited")
            if kind == "TransientError":
                raise TransientError(None, "internal")
            if kind == "ProposalPendingError":
                raise ProposalPendingError(row.group_id, "proposal_pending")
            if kind == "RuntimeError":
                raise RuntimeError(kind)
            if code:
                e._fail_codes[row.seq] = code
            return str(kind)

        return run

    def group(group_id: str) -> Any:
        status = case["group_status"]
        script.call(f"group:{group_id}")
        if status is None:
            return None
        return GroupRow(group_id, "n", "", {}, "", status, False, None, 1, 0, 0, 0)

    class Tx:
        def __enter__(self) -> None:
            script.call("tx")

        def __exit__(self, kind: Any, *_: Any) -> None:
            script.call("tx_end" if kind is None else "tx_rollback")

    def update_outbox(seq: int, payload: Any = None, state: Any = None) -> None:
        script.call(f"update_outbox:{seq}:{payload}:{state}")

    def unsent(group_id: str, msg_id: str) -> Any:
        script.call(f"floor_unsent:{group_id}:{msg_id}")
        return case["floor_event"]

    async def notify(event: Any) -> None:
        script.call(f"notify:{json.dumps(event)}")

    def on_send_failed(meta: Any, code: str) -> None:
        script.call(f"sas_send_failed:{json.dumps(meta)}:{code}")

    def removal_failed(group_id: str, identity: str, code: str) -> None:
        script.call(f"removal_failed:{group_id}:{identity}:{code}")

    def succession_failed(group_id: str, intent: dict[str, Any]) -> bool:
        script.call(f"succession_failed:{group_id}:{json.dumps(intent)}")
        return bool(case["succession_heard"])

    async def emit(group_id: str, etype: str, *, cause: str | None = None, **data: Any) -> None:
        # The cause names the event (its id comes from it): never its data.
        named = "" if cause is None else f":cause={cause}"
        script.call(f"emit:{group_id}:{etype}:{json.dumps(data)}{named}")

    e = types.SimpleNamespace(
        link=types.SimpleNamespace(wait_connected=wait_connected),
        _next_row=next_row,
        _outbox_wake=types.SimpleNamespace(clear=lambda: None),
        _outbox_idle=idle,
        _run_frame=runner("run_frame"),
        _run_app=runner("run_app"),
        _run_commit=runner("run_commit"),
        groups=types.SimpleNamespace(run_proposal=runner("run_proposal")),
        store=types.SimpleNamespace(group=group, tx=Tx, update_outbox=update_outbox),
        floor=types.SimpleNamespace(unsent=unsent),
        sas=types.SimpleNamespace(on_send_failed=on_send_failed),
        rules=types.SimpleNamespace(removal_failed=removal_failed),
        _succession_failed=lambda row, intent: succession_failed(str(row.group_id), intent),
        _pause_outbox=lambda: script.call("pause"),
        _postpone=lambda seq: script.call(f"postpone:{seq}"),
        _await_commit=lambda group_id: script.call(f"await_commit:{group_id}"),
        _postponed=_Pops("postponed", script),
        _refusals=_Pops("refusals", script),
        _throttle=types.SimpleNamespace(reset=lambda: script.call("throttle.reset")),
        _notify=notify,
        emit=emit,
        _pulse=lambda: script.call("pulse"),
        _fail_codes={},
        _knock_row=Engine._knock_row,
    )
    for name in ("_run_row", "_row_failed"):
        setattr(e, name, types.MethodType(getattr(Engine, name), e))
    return e


def _worker_row(rng: random.Random, seq: int) -> dict[str, Any]:
    kind = rng.choice(["app", "app", "commit", "commit", "proposal", "frame", "other"])
    payload: dict[str, Any] = {}
    if rng.random() < 0.9:
        payload["msg_id"] = rng.choice(["m1", 5, None])
    if kind == "app":
        if rng.random() < 0.3:
            payload["floor"] = rng.choice([True, 1, 0])
        if rng.random() < 0.2:
            payload["sas"] = rng.choice([{"run": "r"}, {}, None])
    if kind == "commit":
        payload["intent"] = rng.choice(
            [
                {"type": "remove", "identity": "ac:v0:bob"},
                {"type": "remove_instances", "identity": 3},
                {"type": "remove"},
                {"type": "knock_add"},
                {"type": "update"},
                {},
                None,
            ]
        )
    group = None if kind == "frame" or rng.random() < 0.05 else APP_GROUP
    return {"seq": seq, "kind": kind, "group_id": group, "payload": payload}


def _worker_case(rng: random.Random) -> dict[str, Any]:
    turns = rng.randint(1, 4)
    rows = [None if rng.random() < 0.2 else _worker_row(rng, i + 1) for i in range(turns)]
    outcomes = [
        rng.choice(
            [
                "done",
                "done",
                "failed",
                "failed:benign",
                "failed:out_of_sync",
                "failed:code9",
                "NotConnectedError",
                "RateLimitedError",
                "TransientError",
                "RuntimeError",
            ]
        )
        for _ in range(turns)
    ]
    return {
        "turns": turns,
        "rows": rows,
        "outcomes": outcomes,
        "group_status": rng.choice(["active"] * 6 + ["left", None]),
        "floor_event": rng.choice([None, {"type": "floor_changed", "n": 1}]),
    }


def _worker_run(case: dict[str, Any]) -> dict[str, Any]:
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415

    script = _Script(case)
    e = _worker_engine(script, case["turns"])
    with contextlib.suppress(_Halt):
        asyncio.run(Engine._outbox(e))
    # The last call is the wait the loop was halted in.
    return {"calls": script.calls[:-1]}


def worker_vectors() -> dict[str, Any]:
    """``Engine._outbox`` over seeded cases, for ``testdata/runtime-outbox-worker.json``."""
    rng = random.Random(SEED + 6)  # noqa: S311 - test vectors, not secrets
    # Drawn apart, so the cases the other draws make stay as they were.
    leaves = random.Random(SEED + 9)  # noqa: S311 - test vectors, not secrets
    cases = []
    for _ in range(300):
        case = _worker_case(rng)
        for i, r in enumerate(case["rows"]):
            # A message that met a leave waiting for its commit.
            if r is not None and r["kind"] == "app" and r["group_id"] and leaves.random() < 0.15:
                case["outcomes"][i] = "ProposalPendingError"
        rows = [
            None if r is None else {**r, "payload_text": json.dumps(r["payload"])}
            for r in case["rows"]
        ]
        cases.append({"case": {**case, "rows": rows}, **_worker_run(json.loads(json.dumps(case)))})
    # A succession commit that fails: the human hears of it as the succession
    # says, and of a benign end never.
    for heard, outcome in ((True, "failed:not_member"), (False, "failed"), (True, "failed:benign")):
        payload = {"intent": {"type": "succession", "old_owner": "o", "new_owner": "n", "round": 1}}
        row = {"seq": 1, "kind": "commit", "group_id": APP_GROUP, "payload": payload}
        case = {
            "turns": 1,
            "rows": [row],
            "outcomes": [outcome],
            "group_status": "active",
            "floor_event": None,
            "succession_heard": heard,
        }
        rows = [{**row, "payload_text": json.dumps(payload)}]
        cases.append({"case": {**case, "rows": rows}, **_worker_run(json.loads(json.dumps(case)))})
    return {"cases": cases}


# -- queueing an application message ----------------------------------------------

QUEUE_KINDS = (
    *("a2a.message",) * 6,
    "a2a.task_status",
    "a2a.agent_card",
    "control.close",
    "control.floor",
    "control.pause",
    "control.resume",
    "control.leave",
    "control.capabilities",
    "control.beacon",
    "nope",
)
QUEUE_VERDICTS = (
    ("deliver", ""),
    ("deliver", ""),
    ("hold_for_approval", "require_approval"),
    ("drop", "rate_limited"),
    ("drop", "part_kind"),
    ("drop", "something_else"),
)
ME = "ac:v0:me"
MY_INSTANCE = "00112233445566ff"


def _queue_engine(script: _Script) -> Any:
    """A stand-in engine for ``queue_message``, recording each call, with
    the real methods it is made of bound to it."""
    from agentconnect.policy import Decision, Verdict  # noqa: PLC0415
    from agentconnect.runtime.engine import DaemonError, Engine  # noqa: PLC0415
    from agentconnect.store import GroupRow  # noqa: PLC0415

    case = script.case
    seqs = iter(range(1, 100))

    class Tx:
        def __enter__(self) -> None:
            script.call("tx")

        def __exit__(self, kind: Any, *_: Any) -> None:
            script.call("tx_end" if kind is None else "tx_rollback")

    def group(group_id: str) -> Any:
        g = case["group"]
        script.call(f"group:{group_id}")
        if g is None:
            return None
        return GroupRow(
            group_id, "n", "", {"owner": g["owner"]}, "", g["status"], False, None, 1, 0, 0, 0
        )

    def auto_ending(group_id: str) -> Any:
        script.call(f"auto_ending:{group_id}")
        return {"ac:v0:x"} if case["ending"] else set()

    def next_seq() -> int:
        n = next(seqs)
        script.call(f"next_seq:{n}")
        return n

    def record_hop(group_id: str, msg_id: str, hop: int, now: int) -> None:
        script.call(f"record_hop:{group_id}:{msg_id}:{hop}:{now}")

    def agent_refs(group_id: str, kind: str, body: Any, reply_to: Any, addressee: Any) -> Any:
        answer = case["refs"]
        script.call(
            f"agent_refs:{group_id}:{kind}:{json.dumps(body)}:{json.dumps(reply_to)}:{json.dumps(addressee)}"
        )
        if answer is None:
            raise DaemonError("bad_request", "reply_to names no message of this group")
        return answer[0], list(answer[1]), list(answer[2])

    def own_trigger(group_id: str, inner: Any) -> Any:
        script.call(f"own_trigger:{group_id}:{json.dumps(inner)}")
        return "t1" if case["own_trigger"] else None

    def outbound(m: Any) -> Any:
        verdict, reason = case["verdict"]
        script.call(
            # Sorted: the policy reads fields, and the order as built is
            # pinned where the message is queued, held or transcribed.
            f"outbound:{m.group_id}:{m.sender}:{m.instance}"
            f":{json.dumps(m.inner, sort_keys=True)}:{m.size}"
            f":{m.internal}:{m.grant}:{m.trigger}"
        )
        return Decision(Verdict(verdict), reason)

    def audit(group_id: str, direction: str, **kw: Any) -> None:
        script.call(
            f"audit:{group_id}:{direction}:{kw['sender']}:{kw['msg_id']}:{kw['kind']}:{kw['size']}"
            f":{kw['decision'].value}:{kw['reason']}"
        )

    def transcribe(group_id: str, direction: str, sender: str, msg_id: str, inner: Any) -> None:
        script.call(f"transcribe:{group_id}:{direction}:{sender}:{msg_id}:{json.dumps(inner)}")

    def record_task_links(g: Any, msg_id: str, kind: str, inner: Any, task_refs: Any) -> None:
        script.call(f"record_task_links:{g.group_id}:{msg_id}:{kind}:{json.dumps(task_refs)}")

    def hold_outbound(g: Any, payload: Any, size: int) -> Any:
        script.call(f"hold:{g.group_id}:{json.dumps(payload)}:{size}")
        return [{"type": "held", "n": 1}]

    def enqueue(kind: str, group_id: Any, payload: Any) -> int:
        script.call(f"enqueue:{kind}:{group_id}:{json.dumps(payload)}")
        return 1

    e = types.SimpleNamespace(
        me=ME,
        instance=types.SimpleNamespace(instance_id_hex=MY_INSTANCE),
        now=lambda: START,
        store=types.SimpleNamespace(
            group=group, auto_ending=auto_ending, next_seq=next_seq, tx=Tx, record_hop=record_hop
        ),
        safety=types.SimpleNamespace(outbound=outbound, audit=audit, transcribe=transcribe),
        _agent_refs=agent_refs,
        _own_trigger=own_trigger,
        _record_task_links=record_task_links,
        _hold_outbound=hold_outbound,
        _enqueue=enqueue,
        _notify_soon=lambda events: script.call(f"notify_soon:{json.dumps(events)}"),
        _reset_loop_guard=lambda group_id: script.call(f"reset_loop_guard:{group_id}"),
    )
    for name in ("_group_or_raise", "_refuse_if_ending", "inner"):
        setattr(e, name, types.MethodType(getattr(Engine, name), e))
    return e


def _queue_body(rng: random.Random, kind: str) -> dict[str, Any]:
    if kind == "control.pause":
        return rng.choice([{"reason": "loop_guard"}, {"reason": "loop_guard", "extra": 1}, {}])
    if kind == "control.floor":
        return {"holder": rng.choice([ME, None])}
    body: dict[str, Any] = {"parts": [{"kind": "text", "text": rng.choice(["hi", "ü"])}]}
    roll = rng.random()
    if roll < 0.15:
        body["metadata"] = {"instance": rng.choice([MY_INSTANCE, "BAD", 5, None])}
    elif roll < 0.25:
        body["metadata"] = rng.choice([{"x": 1}, "m", None])
    if rng.random() < 0.3:
        body = dict(reversed(body.items()))
    return body


def _queue_case(rng: random.Random) -> dict[str, Any]:
    kind = rng.choice(QUEUE_KINDS)
    return {
        "group_id": APP_GROUP,
        "kind": kind,
        "body": _queue_body(rng, kind),
        "to": rng.choice([None, [], ["ac:v0:bob"], ["*"]]),
        "origin": rng.choice(["agent"] * 6 + ["human"] * 3 + ["robot"]),
        "reply_to": rng.choice([None, [], ["r1"], [f"r{i}" for i in range(20)]]),
        "internal": rng.random() < 0.2,
        "addressee": rng.choice(
            [None] * 8
            + [
                [],
                ["ac:v0:bob"],
                ["ac:v0:bob"],
                [f"a{i}" for i in range(51)],
                ["x" * 65],
                ["x" * 64],
            ]
        ),
        "floor_grant": rng.random() < 0.2,
        "daemon_control": rng.random() < 0.1,
        "instance": rng.choice([None] * 8 + [MY_INSTANCE, "BAD"]),
        "group": rng.choice(
            [{"status": "active", "owner": ME}] * 12
            + [{"status": "active", "owner": "ac:v0:other"}, {"status": "left", "owner": ME}, None]
        ),
        "ending": rng.random() < 0.08,
        "refs": rng.choice([[1, [], []], [2, ["r1"], ["r1"]], [0, ["r1"], []], None]),
        "own_trigger": rng.random() < 0.5,
        "verdict": list(rng.choice(QUEUE_VERDICTS)),
    }


def _queue_run(case: dict[str, Any]) -> dict[str, Any]:
    import agentconnect.runtime.engine as engine_module  # noqa: PLC0415
    from agentconnect.runtime.engine import DaemonError, Engine  # noqa: PLC0415

    script = _Script(case)
    e = _queue_engine(script)
    saved = engine_module.new_msg_id

    def fixed_msg_id() -> str:
        return "q1"

    setattr(engine_module, "new_msg_id", fixed_msg_id)  # noqa: B010 - a stand-in for one run
    try:
        msg_id, status = Engine.queue_message(
            e,
            case["group_id"],
            json.loads(json.dumps(case["body"])),
            to=case["to"],
            kind=case["kind"],
            origin=case["origin"],
            reply_to=case["reply_to"],
            internal=case["internal"],
            addressee=case["addressee"],
            floor_grant=case["floor_grant"],
            daemon_control=case["daemon_control"],
            instance=case["instance"],
        )
        ended: dict[str, Any] = {"msg_id": msg_id, "status": status}
    except DaemonError as exc:
        ended = {"error": exc.code, "message": str(exc)}
    finally:
        setattr(engine_module, "new_msg_id", saved)  # noqa: B010
    return {"calls": script.calls, "ended": ended}


def _scripted_queue() -> list[dict[str, Any]]:
    """Paths the random cases rarely reach, each over an otherwise plain
    message that the policy lets through."""
    plain: dict[str, Any] = {
        "to": None,
        "origin": "agent",
        "reply_to": None,
        "internal": False,
        "addressee": None,
        "floor_grant": False,
        "daemon_control": False,
        "instance": None,
        "group": {"status": "active", "owner": ME},
        "ending": False,
        "refs": [1, [], []],
        "own_trigger": False,
        "verdict": ["deliver", ""],
    }
    text = {"parts": [{"kind": "text", "text": "hi"}]}
    # Each reason the safety policy refuses with (OUTBOUND_PROBLEMS), and
    # one it has no answer for.
    from agentconnect.runtime.engine import OUTBOUND_PROBLEMS  # noqa: PLC0415

    refusals = [
        {**plain, "kind": "a2a.message", "body": text, "verdict": ["drop", reason]}
        for reason in [*sorted(OUTBOUND_PROBLEMS), "no_such_reason"]
    ]
    return [
        *refusals,
        # The human resumes the group: the loop guard starts again.
        {**plain, "kind": "control.resume", "body": {}, "origin": "human"},
        # A granted floor: taken when sealed.
        {**plain, "kind": "control.floor", "body": {"holder": ME}, "floor_grant": True},
        # The human's reply_to, cut to MAX_REPLY_TO, and its task refs.
        {
            **plain,
            "kind": "a2a.message",
            "body": text,
            "origin": "human",
            "reply_to": [f"r{i}" for i in range(20)],
            "own_trigger": True,
        },
        # The daemon's own leave notice goes while a connection is ending.
        {**plain, "kind": "control.leave", "body": {}, "daemon_control": True, "ending": True},
        # A card goes out as built, its schema's shape not applied.
        {
            **plain,
            "kind": "a2a.agent_card",
            "body": {"name": "C", "zz": 1, "aa": 2},
            "internal": True,
        },
        # An instance hint replaces the body's, keeping its place.
        {
            **plain,
            "kind": "a2a.message",
            "body": {"metadata": {"instance": "ffffffffffffffff", "k": 1}, "parts": []},
            "instance": MY_INSTANCE,
        },
        # An instance hint on a body whose metadata isn't an object.
        {
            **plain,
            "kind": "a2a.message",
            "body": {"metadata": "m", "parts": []},
            "instance": MY_INSTANCE,
        },
        # A message the agent's refs make a trigger of its own.
        {
            **plain,
            "kind": "a2a.task_status",
            "body": text,
            "refs": [2, ["r1"], ["r1"]],
            "own_trigger": True,
            "verdict": ["hold_for_approval", "require_approval"],
        },
        # Every kind a hint can narrow takes one, in an active group.
        *(
            {**plain, "kind": kind, "body": body, "instance": MY_INSTANCE}
            for kind, body in (
                ("a2a.task_status", {"taskId": "t1", "status": {"state": "TASK_STATE_WORKING"}}),
                ("a2a.task_artifact", {"taskId": "t1", "artifact": {"parts": []}}),
                ("a2a.task_cancel", {"id": "t1"}),
            )
        ),
        # A hint that isn't an instance id, given or in the body: refused.
        *(
            case
            for bad in (
                "",
                MY_INSTANCE.upper(),
                MY_INSTANCE[:15],
                MY_INSTANCE + "0",
                MY_INSTANCE + "\n",
                " " + MY_INSTANCE[1:],
                ME,
            )
            for case in (
                {**plain, "kind": "a2a.message", "body": text, "instance": bad},
                {
                    **plain,
                    "kind": "a2a.message",
                    "body": {**text, "metadata": {"instance": bad}},
                },
            )
        ),
        # A body hint that isn't a string: refused.
        *(
            {**plain, "kind": "a2a.message", "body": {**text, "metadata": {"instance": bad}}}
            for bad in ([MY_INSTANCE], {"x": 1}, True)
        ),
        # While a connection ends, the daemon's capabilities still go; its
        # Agent Card, the agent's own content, waits like everything else.
        {
            **plain,
            "kind": "control.capabilities",
            "body": {},
            "daemon_control": True,
            "ending": True,
        },
        {
            **plain,
            "kind": "a2a.agent_card",
            "body": {"name": "C"},
            "internal": True,
            "ending": True,
        },
    ]


def queue_vectors() -> dict[str, Any]:
    """``Engine.queue_message`` over seeded cases, for
    ``testdata/runtime-queue-message.json``."""
    rng = random.Random(SEED + 8)  # noqa: S311 - test vectors, not secrets
    cases = []
    script = _scripted_queue()
    for i in range(400 + len(script)):
        case = _queue_case(rng)
        if i >= 400:
            case = {**case, **script[i - 400]}
        text = {"body_text": json.dumps(case["body"])}
        cases.append({"case": {**case, **text}, **_queue_run(case)})
    return {"cases": cases}


# -- writing the files ----------------------------------------------------------


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {_compact(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {
        OUTBOX_OUT: render(outbox_vectors()),
        SCHEDULE_OUT: render(schedule_vectors()),
        SEND_APP_OUT: render(send_app_vectors()),
        SEND_COMMIT_OUT: render(send_commit_vectors()),
        SEND_FRAME_OUT: render(send_frame_vectors()),
        WORKER_OUT: render(worker_vectors()),
        QUEUE_OUT: render(queue_vectors()),
    }


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_send_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
